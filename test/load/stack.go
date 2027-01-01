package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// upTimeout bounds building the image and starting the stack from nothing.
	upTimeout = 15 * time.Minute
	// downTimeout bounds removing it, also after an interrupt.
	downTimeout = 2 * time.Minute
)

// stack is a compose project of this run's own.
type stack struct {
	root, project, dir string
	env                []string
	image              string // auth1's; its own unless AUTH1_IMAGE names one
	ownImage           bool
	api                *http.Client // Docker's
}

// replica is an auth1 container.
type replica struct {
	id, name, address, started string
}

// newStack prepares a project: its directory and the variables of stack/compose.yaml. Nothing runs yet.
func newStack(ctx context.Context, root string, vars map[string]string) (*stack, error) {
	dir, err := os.MkdirTemp("", "auth1-load-")
	if err != nil {
		return nil, err
	}
	s := &stack{root: root, project: filepath.Base(dir), dir: dir, image: os.Getenv("AUTH1_IMAGE")}
	s.project = strings.ToLower(s.project)
	// The containers' users must be able to read what is mounted.
	for _, d := range []string{dir, filepath.Join(dir, "data"), filepath.Join(dir, "results")} {
		if err := errors.Join(os.MkdirAll(d, 0o755), os.Chmod(d, 0o755)); err != nil { //nolint:gosec // as above
			return nil, err
		}
	}
	if s.ownImage = s.image == ""; s.ownImage {
		s.image = "auth1:" + s.project
	}
	s.env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+s.project, "LOAD_DIR="+dir, "AUTH1_IMAGE="+s.image, "VERSION=load", "COMMIT="+commit(ctx, root),
		"AUTH1_SECRETS_DIR="+exampleSecrets(root), "AUTH1_HTTP_PORT=0", "AUTH1_METRICS_PORT=0", "NOTIFICATION_PORT=0")
	for name, value := range vars {
		s.env = append(s.env, name+"="+value)
	}
	host, err := s.docker(ctx, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return nil, err
	}
	s.api, err = dockerClient(strings.TrimSpace(host))
	return s, err
}

// dockerClient returns a client of Docker's API at host, for any URL of http://docker.
func dockerClient(host string) (*http.Client, error) {
	u, err := url.Parse(host)
	if err != nil || (u.Scheme != "unix" && u.Scheme != "tcp") {
		return nil, fmt.Errorf("docker at %q: the load test needs a unix or tcp address, on this machine", host)
	}
	network, address := u.Scheme, u.Host
	if network == "unix" {
		address = u.Path
	}
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}}, nil
}

// docker runs docker and returns its standard output.
func (s *stack) docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // this command's own arguments
	cmd.Env = s.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("docker %s: %w\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

// composeArgs are the arguments of docker for a compose command on the project.
func (s *stack) composeArgs(args ...string) []string {
	return append([]string{"compose", "--file", filepath.Join(s.root, "deploy", "compose", "compose.yaml"),
		"--file", filepath.Join(s.root, "test", "load", "stack", "compose.yaml"), "--profile", "load"}, args...)
}

func (s *stack) compose(ctx context.Context, args ...string) (string, error) {
	return s.docker(ctx, s.composeArgs(args...)...)
}

// up builds auth1's image, unless one is named, starts n replicas of it with what they need, and
// returns them once each is ready.
func (s *stack) up(ctx context.Context, n int) ([]replica, error) {
	ctx, cancel := context.WithTimeout(ctx, upTimeout)
	defer cancel()
	if s.ownImage {
		if _, err := s.compose(ctx, "build", "auth1"); err != nil {
			return nil, err
		}
	}
	// "ready" brings the rest along, but not the notification service, which no flow under load needs.
	if _, err := s.compose(ctx, "up", "--no-build", "--detach", "--wait", "--scale", fmt.Sprintf("auth1=%d", n), "ready"); err != nil {
		return nil, err
	}
	ids, err := s.containers(ctx, "auth1")
	if err != nil {
		return nil, err
	}
	if len(ids) != n {
		return nil, fmt.Errorf("%d auth1 containers run, want %d", len(ids), n)
	}
	var replicas []replica
	for _, id := range ids {
		c, err := s.inspect(ctx, id)
		if err != nil {
			return nil, err
		}
		r := replica{id: id, name: strings.TrimPrefix(c.Name, "/"+s.project+"-"), started: c.State.StartedAt}
		for _, network := range c.NetworkSettings.Networks {
			r.address = network.IPAddress
		}
		if err := s.waitReady(ctx, r); err != nil {
			return nil, err
		}
		replicas = append(replicas, r)
	}
	slices.SortFunc(replicas, func(a, b replica) int { return strings.Compare(a.name, b.name) })
	return replicas, nil
}

// containers returns the ids of a service's containers.
func (s *stack) containers(ctx context.Context, service string) ([]string, error) {
	out, err := s.compose(ctx, "ps", "--all", "--quiet", service)
	return strings.Fields(out), err
}

type inspected struct {
	Name  string
	State struct {
		Running, OOMKilled bool
		ExitCode           int
		StartedAt          string
	}
	NetworkSettings struct {
		Networks map[string]struct{ IPAddress string }
	}
}

func (s *stack) inspect(ctx context.Context, id string) (inspected, error) {
	var c inspected
	out, err := s.docker(ctx, "container", "inspect", "--format", "{{json .}}", id)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(out), &c)
}

// fetch gets a URL from inside the stack, where the replicas have addresses of their own and nothing
// needs to be published.
func (s *stack) fetch(ctx context.Context, url string) (string, error) {
	return s.compose(ctx, "exec", "-T", "redis", "wget", "-q", "-T", "10", "-O", "-", url)
}

// waitReady waits until r is ready with everything it uses: Redis too, without which there is no rate
// limit, though /readyz passes.
func (s *stack) waitReady(ctx context.Context, r replica) error {
	for deadline := time.Now().Add(time.Minute); ; {
		body, err := s.fetch(ctx, "http://"+r.address+":8080/readyz")
		if err == nil && !strings.Contains(body, `"failing"`) && strings.Contains(body, `"redis"`) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("%s is not ready: %q", r.name, body), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// scrapes reads the metrics of each replica.
func (s *stack) scrapes(ctx context.Context, replicas []replica) ([]scrape, error) {
	out := make([]scrape, len(replicas))
	for i, r := range replicas {
		text, err := s.fetch(ctx, "http://"+r.address+":9090/metrics")
		if err != nil {
			return nil, err
		}
		if out[i], err = parseScrape(strings.NewReader(text)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// dsn returns the connection string of auth1_app, from this machine.
func (s *stack) dsn(ctx context.Context) (string, error) {
	// Docker Desktop has been seen to start a container without its published port, shown as ":0".
	for try := 1; ; try++ {
		out, err := s.compose(ctx, "port", "postgres", "5432")
		if err != nil {
			return "", err
		}
		address := strings.TrimSpace(out)
		if address != "" && !strings.HasSuffix(address, ":0") {
			return "postgres://auth1_app:auth1_app@" + address + "/auth1?sslmode=disable", nil
		}
		if try == 3 {
			return "", fmt.Errorf("the port of postgres is not published: %q", address)
		}
		time.Sleep(time.Second)
	}
}

// analyze has PostgreSQL count the seeded rows now: autovacuum would do it in the middle of a run.
func (s *stack) analyze(ctx context.Context) error {
	_, err := s.compose(ctx, "exec", "-T", "postgres", "psql", "--username=postgres", "--dbname=auth1", "--quiet", "--command=VACUUM ANALYZE")
	return err
}

// readStats reads a container's state now.
func (s *stack) readStats(ctx context.Context, id string) (stats, error) {
	var st stats
	body, err := s.openStats(ctx, id, "stream=0&one-shot=1")
	if err != nil {
		return st, err
	}
	defer func() { _ = body.Close() }()
	return st, json.NewDecoder(body).Decode(&st)
}

func (s *stack) openStats(ctx context.Context, id, query string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+id+"/stats?"+query, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.api.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("the state of container %s: %s", id, resp.Status)
	}
	return resp.Body, nil
}

// watcher samples containers, about once a second, from watch until stop.
type watcher struct {
	s       *stack
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	samples map[string][]stats
}

// watch starts sampling the containers, by id.
func (s *stack) watch(ctx context.Context, ids ...string) *watcher {
	ctx, cancel := context.WithCancel(ctx)
	w := &watcher{s: s, cancel: cancel, samples: map[string][]stats{}}
	for _, id := range ids {
		w.wg.Go(func() { w.sample(ctx, id) })
	}
	return w
}

// sample collects the samples of a container, which may not exist yet, until ctx ends or it stops.
func (w *watcher) sample(ctx context.Context, id string) {
	var body io.ReadCloser
	for {
		var err error
		if body, err = w.s.openStats(ctx, id, "stream=1"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	defer func() { _ = body.Close() }()
	lines := bufio.NewReader(body)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return
		}
		var st stats
		// A container that has stopped is reported with nothing used.
		if json.Unmarshal(line, &st) == nil && st.CPU.Usage.Total > 0 {
			w.add(id, st)
		}
	}
}

func (w *watcher) add(id string, st stats) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.samples[id] = append(w.samples[id], st)
}

// stop ends the sampling and returns what each container used over a load that lasted so long.
func (w *watcher) stop(ctx context.Context, load time.Duration) map[string]usage {
	w.cancel()
	w.wg.Wait()
	out := map[string]usage{}
	for id, samples := range w.samples {
		if last, err := w.s.readStats(ctx, id); err == nil && last.CPU.Usage.Total > 0 {
			samples = append(samples, last)
		}
		out[id] = usageOf(samples, load)
	}
	return out
}

// saveLogs writes auth1's logs to the file at path, also after an interrupt. They hold nothing secret (G-6).
func (s *stack) saveLogs(ctx context.Context, path string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	logs, err := s.compose(ctx, "logs", "--no-color", "--timestamps", "auth1")
	if err := errors.Join(err, os.WriteFile(path, []byte(logs), 0o600)); err != nil {
		log.Printf("auth1's logs were not kept: %v", err)
	}
}

// down removes everything of the project: containers, volumes, its own image and its directory. An
// interrupt, which ends ctx, does not keep it from doing so.
func (s *stack) down(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), downTimeout)
	defer cancel()
	_, err := s.compose(ctx, "down", "--volumes", "--remove-orphans", "--timeout", "30")
	if s.ownImage {
		// Not there when the build failed.
		if id, lerr := s.docker(ctx, "image", "ls", "--quiet", s.image); lerr == nil && strings.TrimSpace(id) != "" {
			_, rerr := s.docker(ctx, "image", "rm", s.image)
			err = errors.Join(err, rerr)
		}
	}
	if err != nil {
		err = fmt.Errorf("the stack %s may be left behind: %w", s.project, err)
	}
	return errors.Join(err, os.RemoveAll(s.dir))
}
