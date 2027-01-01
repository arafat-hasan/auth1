package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/arafat-hasan/auth1/internal/config"
)

// hashPoint is the timing of one set of parameters.
type hashPoint struct {
	Memory     config.ByteSize `json:"memory"`
	Iterations int             `json:"iterations"`
	AtOnce     int             `json:"at_once"`
	PodMemory  config.ByteSize `json:"pod_memory"` // the container's limit
	GoMemory   string          `json:"go_memory"`  // GOMEMLIMIT
	Killed     bool            `json:"oom_killed"` // the container, for memory; nothing else is set then
	Go         string          `json:"go"`
	// For each run: the median and the p95 of its hashes, in milliseconds, and the hashes a second.
	Median, P95, Throughput []float64
	PeakMemory              uint64  `json:"peak_memory"`     // bytes, 0 when the kernel does not say
	ThrottledShare          float64 `json:"throttled_share"` // of the scheduling periods
}

// argon2 is the configuration of the point.
func (p hashPoint) argon2() config.Argon2 {
	return config.Argon2{Memory: p.Memory, Iterations: p.Iterations, Parallelism: 1, MaxConcurrent: p.AtOnce}
}

// runHash is the command "hash": it times every combination in a container of its own, so that one that
// does not fit into the pod's memory ends only its own.
func runHash(ctx context.Context, args []string) (err error) {
	root := repoRoot()
	d, err := readDeployment(root)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	memory := fs.String("memory", "19MiB,32MiB,48MiB,64MiB,96MiB,128MiB", "passwords.argon2.memory, several")
	iterations := fs.String("iterations", "2,3", "passwords.argon2.iterations, several")
	atOnce := fs.String("at-once", "1,2,3,4", "hashes at once, several: what max_concurrent allows")
	runs := fs.Int("runs", 5, "runs of each combination")
	hashes := fs.Int("hashes", 40, "hashes of each run")
	fs.Float64Var(&d.CPUs, "cpus", d.CPUs, "the container's CPU limit")
	var pod config.ByteSize
	fs.TextVar(&pod, "pod-memory", pod, "the container's memory limit; the default is what TDD-08 §8 gives a pod for each combination")
	cpuset := fs.String("cpuset", "", "the host's CPUs to keep to")
	outDir := fs.String("out", "", "the directory for the results; default logs/load/<time>")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	points, err := combinations(*memory, *iterations, *atOnce)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 || *runs < 1 || *hashes < 1 {
		return errors.New("-runs and -hashes must be at least 1, and there are no other arguments")
	}
	host, err := dockerHost(ctx)
	if err != nil {
		return err
	}
	out, err := resultsDir(root, *outDir)
	if err != nil {
		return err
	}
	s, err := newStack(ctx, root, variables(d, cpuPlan{Auth1: *cpuset}))
	if err != nil {
		return err
	}
	s.ownImage = false // nothing is built
	defer func() { err = errors.Join(err, s.down(ctx)) }()
	if err := buildForLinux(ctx, root, host.Architecture, filepath.Join(s.dir, "load")); err != nil {
		return err
	}
	// Redis is the container that describes the host; it does nothing meanwhile.
	if _, err := s.compose(ctx, "up", "--detach", "--wait", "--no-deps", "redis"); err != nil {
		return err
	}
	r := hashReport{Deployment: d, CPUSet: *cpuset, Runs: *runs, Hashes: *hashes}
	if r.Environment, err = s.environment(ctx, host); err != nil {
		return err
	}
	r.Environment.Images, r.Environment.Binary = nil, "" // none of them runs
	plain := s.env
	for i, p := range points {
		d.Argon2 = p.argon2()
		if d.size(); pod != 0 {
			d.Memory, d.GoMemory = pod, goShare(pod, p.Memory)
		}
		s.env = slices.Clone(plain)
		for name, value := range variables(d, cpuPlan{Auth1: *cpuset}) {
			s.env = append(s.env, name+"="+value)
		}
		if p, err = s.timeHash(ctx, p, *runs, *hashes); err != nil {
			break
		}
		p.PodMemory, p.GoMemory = d.Memory, d.goMemory()
		r.Points = append(r.Points, p)
		log.Printf("load: %d of %d: %s", i+1, len(points), p.line())
	}
	if len(r.Points) == 0 {
		return err
	}
	log.Printf("load: the results are in %s", out)
	return errors.Join(err, r.write(out))
}

// combinations returns every combination of the lists, each within the floors.
func combinations(memory, iterations, atOnce string) ([]hashPoint, error) {
	var out []hashPoint
	for _, m := range strings.Split(memory, ",") {
		size, err := config.ParseByteSize(strings.TrimSpace(m))
		if err != nil {
			return nil, fmt.Errorf("-memory: %w", err)
		}
		for _, t := range strings.Split(iterations, ",") {
			times, err := strconv.Atoi(strings.TrimSpace(t))
			if err != nil {
				return nil, fmt.Errorf("-iterations: %w", err)
			}
			for _, c := range strings.Split(atOnce, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(c))
				if err != nil {
					return nil, fmt.Errorf("-at-once: %w", err)
				}
				p := hashPoint{Memory: size, Iterations: times, AtOnce: n}
				if err := checkArgon2(p.argon2()); err != nil {
					return nil, err
				}
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// buildForLinux builds this command for the containers of the host.
func buildForLinux(ctx context.Context, root, architecture, out string) error {
	arch, ok := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[architecture]
	if !ok {
		arch = architecture
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, "./test/load") //nolint:gosec // this command's own arguments
	cmd.Dir, cmd.Env = root, append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if text, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %w\n%s", err, text)
	}
	return os.Chmod(out, 0o755) //nolint:gosec // the container's user runs it
}

// timeHash runs hash-point for p in a container with the pod's limits.
func (s *stack) timeHash(ctx context.Context, p hashPoint, runs, hashes int) (hashPoint, error) {
	name := s.project + "-hash-run"
	out, err := s.compose(ctx, "run", "--no-deps", "-T", "--name", name, "hash", "hash-point",
		"-memory", p.Memory.String(), "-iterations", strconv.Itoa(p.Iterations), "-at-once", strconv.Itoa(p.AtOnce),
		"-runs", strconv.Itoa(runs), "-hashes", strconv.Itoa(hashes))
	if err != nil {
		c, ierr := s.inspect(ctx, name)
		if ierr != nil || !c.State.OOMKilled {
			return p, errors.Join(err, ierr)
		}
		p.Killed = true
	} else if err := json.Unmarshal([]byte(out), &p); err != nil {
		return p, fmt.Errorf("hash-point: %w", err)
	}
	_, err = s.docker(ctx, "rm", "--force", name)
	return p, err
}

// runHashPoint is the command "hash-point", run in the container: it writes one hashPoint as JSON.
func runHashPoint(ctx context.Context, args []string) error {
	a := config.Argon2{Parallelism: 1}
	fs := flag.NewFlagSet("hash-point", flag.ContinueOnError)
	fs.TextVar(&a.Memory, "memory", 64*config.MiB, "")
	fs.IntVar(&a.Iterations, "iterations", 2, "")
	fs.IntVar(&a.MaxConcurrent, "at-once", 1, "")
	runs := fs.Int("runs", 1, "")
	hashes := fs.Int("hashes", 1, "")
	secrets := fs.String("secrets", "/secrets", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkArgon2(a); err != nil {
		return err
	}
	p, err := timeHashes(ctx, a, *secrets, *runs, *hashes)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(p)
}

// timeHashes times auth1's own hasher, pepper and normalisation included, with a.MaxConcurrent hashes at
// once. A short run before the first is discarded.
func timeHashes(ctx context.Context, a config.Argon2, secrets string, runs, hashes int) (hashPoint, error) {
	p := hashPoint{Memory: a.Memory, Iterations: a.Iterations, AtOnce: a.MaxConcurrent, Go: goVersion()}
	peppers, err := loadPeppers(secrets)
	if err != nil {
		return p, err
	}
	h, err := newHasher(a, peppers)
	if err != nil {
		return p, err
	}
	batch := func(n int) ([]float64, time.Duration, error) {
		took := make([]float64, n)
		start := time.Now()
		g, ctx := errgroup.WithContext(ctx)
		// Never more than there are slots, so that no time is a wait for one.
		g.SetLimit(a.MaxConcurrent)
		for i := range n {
			g.Go(func() error {
				began := time.Now()
				_, _, err := h.Hash(ctx, []byte("correct horse battery staple"))
				took[i] = float64(time.Since(began)) / float64(time.Millisecond)
				return err
			})
		}
		err := g.Wait()
		return took, time.Since(start), err
	}
	if _, _, err := batch(2 * a.MaxConcurrent); err != nil {
		return p, err
	}
	before := readCgroup()
	for range runs {
		took, wall, err := batch(hashes)
		if err != nil {
			return p, err
		}
		slices.Sort(took)
		p.Median = append(p.Median, spreadOf(took).Median)
		p.P95 = append(p.P95, took[(len(took)*95+99)/100-1])
		p.Throughput = append(p.Throughput, float64(hashes)/wall.Seconds())
	}
	after := readCgroup()
	p.PeakMemory = after.peak
	if periods := after.periods - before.periods; periods > 0 {
		p.ThrottledShare = float64(after.throttled-before.throttled) / float64(periods)
	}
	return p, nil
}
