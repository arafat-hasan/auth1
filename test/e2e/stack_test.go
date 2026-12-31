//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the "pgx" driver
	"github.com/lestrrat-go/jwx/v3/jwk"
	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

const (
	repo = "../.."
	// upTimeout bounds building the images and starting the stack from nothing.
	upTimeout = 10 * time.Minute
	// downTime is kept back from go test's -timeout, to save the logs and take the stack down.
	downTime = 3 * time.Minute
	// casesEnv is set in the process that runs the cases, to the stack's directory.
	casesEnv = "AUTH1_E2E_CASES"
)

// httpClient gives up on an answer that does not come, longer than any request may wait.
var httpClient = &http.Client{Timeout: time.Minute}

// stack is the running compose project. The tests share it.
type stack struct {
	project string
	dir     string // holds the configurations and secrets the containers mount
	env     []string
	images  []stackImage

	a, b, policy, small *replica
	inbox               string // the fake notification service
	db                  *sql.DB
	events              *eventLog
	contract            *apitest.Validator
	contractMu          sync.Mutex // the validator is not made for concurrent use
	eventSchema         *eventtest.Validator

	// replicaB is held by a test that restarts B, or needs it to stay up.
	replicaB sync.Mutex
}

// stackImage is an image the stack runs.
type stackImage struct {
	service, name string
	named         bool // by the caller: used as it is, neither built nor removed
}

// replica is one auth1 service. Its published ports change when its container restarts.
type replica struct {
	service      string
	api, metrics atomic.Value // string, base URLs
}

func (r *replica) url() string { return r.api.Load().(string) }

// s is the stack, set by TestMain before any test runs.
var s *stack

// started counts the cases that began, so that a -run which matches none is not taken for a pass.
var started atomic.Int64

// TestMain runs twice. The process go test starts brings the stack up, and runs the cases in a
// second one (casesEnv), so that a panic or a timeout there still leaves somebody to save the logs
// and take the stack down.
func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.list").Value.String() != "" {
		os.Exit(m.Run())
	}
	if dir := os.Getenv(casesEnv); dir != "" {
		os.Exit(runCases(m, stackOf(os.Getenv("AUTH1_E2E_PROJECT"), dir)))
	}
	os.Exit(run())
}

// run brings the stack up, runs the cases in a process of their own and takes the stack down, also
// when it is interrupted.
func run() (code int) {
	began := time.Now()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	project := os.Getenv("AUTH1_E2E_PROJECT")
	if project == "" {
		project = fmt.Sprintf("auth1-e2e-%d", os.Getpid())
	}
	keep := os.Getenv("AUTH1_E2E_KEEP") == "1"
	st, err := newStack(project, keep)
	if err != nil {
		log.Printf("e2e: %v", err)
		return 1
	}
	defer func() {
		if code != 0 {
			st.saveLogs()
		}
		if keep {
			log.Printf("e2e: kept the stack %s", project)
			return
		}
		if err := st.down(); err != nil {
			log.Printf("e2e: the stack %s may be left behind: %v", project, err)
			code = 1
		}
	}()
	if err := st.up(ctx); err != nil {
		log.Printf("e2e: %v", err)
		return 1
	}
	log.Printf("e2e: the stack %s is up after %s", project, time.Since(began).Round(time.Second))

	args := os.Args[1:]
	if limit := flag.Lookup("test.timeout").Value.(flag.Getter).Get().(time.Duration); limit > 0 {
		left := limit - time.Since(began) - downTime
		if left <= 0 {
			log.Printf("e2e: -timeout %s leaves no time for the cases", limit)
			return 1
		}
		args = append(args, "-test.timeout="+left.String()) // the last one counts
	}
	self, err := os.Executable()
	if err != nil {
		log.Printf("e2e: %v", err)
		return 1
	}
	cases := exec.CommandContext(ctx, self, args...) //nolint:gosec // this test binary
	cases.Env = append(os.Environ(), casesEnv+"="+st.dir, "AUTH1_E2E_PROJECT="+project)
	cases.Stdout, cases.Stderr = os.Stdout, os.Stderr
	if err := cases.Run(); err != nil {
		log.Printf("e2e: the cases: %v", errors.Join(err, ctx.Err()))
		return 1
	}
	return 0
}

// runCases runs the cases on the stack that is up.
func runCases(m *testing.M, st *stack) int {
	if err := st.connect(); err != nil {
		log.Printf("e2e: %v", err)
		return 1
	}
	s = st
	code := m.Run()
	if code == 0 && started.Load() == 0 {
		log.Print("e2e: no case ran: -run matches none")
		return 1
	}
	return code
}

func newStack(project string, keep bool) (*stack, error) {
	dir := filepath.Join(os.TempDir(), project)
	if !keep {
		var err error
		if dir, err = os.MkdirTemp("", project+"-"); err != nil {
			return nil, err
		}
	}
	// The containers' user must be able to read what is mounted.
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // as above
		return nil, err
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // as above
		return nil, err
	}
	secrets := filepath.Join(dir, "secrets")
	// A kept stack has the directory mounted, so it stays as it is.
	if _, err := os.Stat(secrets); errors.Is(err, os.ErrNotExist) {
		if err := os.CopyFS(secrets, os.DirFS(filepath.Join(repo, "testdata", "example", "secrets"))); err != nil {
			return nil, err
		}
	}
	config, err := os.ReadFile(filepath.Join("stack", "config.yaml"))
	if err != nil {
		return nil, err
	}
	policy, err := policyConfig(config)
	if err != nil {
		return nil, err
	}
	for name, content := range map[string][]byte{"config.yaml": config, "policy.yaml": policy} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil { //nolint:gosec // as above
			return nil, err
		}
	}
	return stackOf(project, dir), nil
}

// stackOf is the project's stack on the directory that newStack filled.
func stackOf(project, dir string) *stack {
	st := &stack{project: project, dir: dir, env: append(os.Environ(),
		"COMPOSE_PROJECT_NAME="+project, "E2E_DIR="+dir, "AUTH1_SECRETS_DIR="+filepath.Join(dir, "secrets"),
		"AUTH1_HTTP_PORT=0", "AUTH1_METRICS_PORT=0", "NOTIFICATION_PORT=0")}
	// Images of the project's own, unless others are named: a run never replaces yours.
	for _, i := range []struct{ service, variable, own string }{
		{"auth1", "AUTH1_IMAGE", "auth1"}, {"notification", "NOTIFICATION_IMAGE", "auth1-fake-notification"},
	} {
		image := stackImage{service: i.service, name: os.Getenv(i.variable), named: true}
		if image.name == "" {
			image.name, image.named = i.own+":"+project, false
		}
		st.images = append(st.images, image)
		st.env = append(st.env, i.variable+"="+image.name)
	}
	return st
}

// policyConfig is config with the other setting of each case that has two: the old address is only
// told of an email change (T-6), no address outside the container may name a caller (T-10), a phone
// is required (T-21) and a reset takes a code by SMS (T-38).
func policyConfig(config []byte) ([]byte, error) {
	var c map[string]any
	if err := yaml.Unmarshal(config, &c); err != nil {
		return nil, err
	}
	c["identifier_changes"] = map[string]any{"confirm_old_email": "notify"}
	c["recovery"] = map[string]any{"sms_step_up": true}
	c["identifiers"].(map[string]any)["phone"].(map[string]any)["required"] = true
	c["service_auth"].(map[string]any)["mesh"].(map[string]any)["trusted_sidecar_cidrs"] = []string{"127.0.0.1/32"}
	return yaml.Marshal(c)
}

// compose runs docker compose on the project and returns its standard output.
func (st *stack) compose(ctx context.Context, args ...string) (string, error) {
	args = append([]string{"compose", "--file", filepath.Join(repo, "deploy", "compose", "compose.yaml"),
		"--file", filepath.Join("stack", "compose.yaml")}, args...)
	return st.docker(ctx, args...)
}

func (st *stack) docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // the suite's own arguments
	cmd.Env = st.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("docker %s: %w\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

// up builds the images that nobody named, starts the stack and waits until it is healthy.
func (st *stack) up(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, upTimeout)
	defer cancel()
	for _, image := range st.images {
		if !image.named {
			if _, err := st.compose(ctx, "build", image.service); err != nil {
				return err
			}
		} else if _, err := st.docker(ctx, "image", "inspect", image.name); err != nil {
			if _, err := st.docker(ctx, "pull", image.name); err != nil {
				return err
			}
		}
	}
	// The migrations first, so that the active key can be recorded as published an hour ago: a new
	// database would make it wait min_publish_before_use.
	if _, err := st.compose(ctx, "run", "--rm", "migrate"); err != nil {
		return err
	}
	db, err := st.openDB(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	kid, err := keyID("rs256.pem")
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO signing_keys (kid, alg, first_published_at)
		VALUES ($1, 'RS256', now() - interval '1 hour') ON CONFLICT DO NOTHING`, kid); err != nil {
		return err
	}
	_, err = st.compose(ctx, "up", "--no-build", "--detach", "--wait")
	return err
}

func (st *stack) openDB(ctx context.Context) (*sql.DB, error) {
	address, err := st.port(ctx, "postgres", "5432")
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("pgx", "postgres://postgres:postgres@"+address+"/auth1?sslmode=disable")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	return db, nil
}

// connect finds what the cases talk to on the stack that is up, and waits until every auth1 is ready.
func (st *stack) connect() error {
	ctx, cancel := context.WithTimeout(context.Background(), upTimeout)
	defer cancel()
	var err error
	if st.db, err = st.openDB(ctx); err != nil {
		return err
	}
	st.a, st.b = &replica{service: "auth1"}, &replica{service: "auth1-b"}
	st.policy, st.small = &replica{service: "auth1-policy"}, &replica{service: "auth1-small"}
	for _, r := range []*replica{st.a, st.b, st.policy, st.small} {
		if err := st.locate(ctx, r); err != nil {
			return err
		}
	}
	address, err := st.port(ctx, "notification", "8025")
	if err != nil {
		return err
	}
	st.inbox = "http://" + address
	if address, err = st.port(ctx, "rabbitmq", "5672"); err != nil {
		return err
	}
	if st.events, err = consume("amqp://auth1:auth1@" + address + "/"); err != nil {
		return err
	}
	f := &fatal{}
	st.contract, st.eventSchema = apitest.New(f), eventtest.New(f)
	return f.err
}

// fatal is the TB of what TestMain builds, outside any test.
type fatal struct{ err error }

func (*fatal) Helper() {}
func (f *fatal) Errorf(format string, args ...any) {
	f.err = errors.Join(f.err, fmt.Errorf(format, args...))
}
func (f *fatal) Fatalf(format string, args ...any) { f.Errorf(format, args...) }

// port returns the address that a service's port is published on. Docker Desktop has been seen to
// start a container without the ports it should publish, which compose shows as ":0"; the container
// is then started again, which publishes them.
func (st *stack) port(ctx context.Context, service, port string) (string, error) {
	for try := 1; ; try++ {
		out, err := st.compose(ctx, "port", service, port)
		address := strings.TrimSpace(out)
		if err != nil {
			return "", err
		}
		if address != "" && !strings.HasSuffix(address, ":0") {
			return address, nil
		}
		if try == 4 {
			return "", fmt.Errorf("port %s of %s is not published: %q", port, service, address)
		}
		log.Printf("e2e: port %s of %s is not published; starting it again", port, service)
		if _, err := st.compose(ctx, "restart", "--no-deps", service); err != nil {
			return "", err
		}
		if _, err := st.compose(ctx, "up", "--detach", "--wait", "--no-deps", "--no-recreate", service); err != nil {
			return "", err
		}
	}
}

// locate finds r's published ports and waits until it is ready.
func (st *stack) locate(ctx context.Context, r *replica) error {
	metrics, err := st.port(ctx, r.service, "9090")
	if err != nil {
		return err
	}
	api, err := st.port(ctx, r.service, "8080")
	if err != nil {
		return err
	}
	r.metrics.Store("http://" + metrics)
	r.api.Store("http://" + api)
	for deadline := time.Now().Add(time.Minute); ; {
		body, status, err := fetch(ctx, r.url()+"/readyz")
		// Ready without Redis and the broker, but the suite needs both.
		if err == nil && status == http.StatusOK && !strings.Contains(body, `"status":"failing"`) &&
			strings.Contains(body, `"broker"`) && strings.Contains(body, `"redis"`) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("%s is not ready: %d %s", r.service, status, body), err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// fetch gets url and returns the body and status.
func fetch(ctx context.Context, url string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return string(body), resp.StatusCode, err
}

// logs returns the log of every container of the project since it was created.
func (st *stack) logs(ctx context.Context) (string, error) {
	return st.compose(ctx, "logs", "--no-color", "--timestamps")
}

func (st *stack) saveLogs() {
	dir := os.Getenv("AUTH1_E2E_LOGS")
	if dir == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	logs, err := st.logs(ctx)
	ps, psErr := st.compose(ctx, "ps", "--all")
	if err := errors.Join(err, psErr, os.MkdirAll(dir, 0o750),
		os.WriteFile(filepath.Join(dir, "containers.log"), []byte(ps+"\n"+logs), 0o600)); err != nil {
		log.Printf("e2e: save the logs: %v", err)
		return
	}
	log.Printf("e2e: the containers' logs are in %s", dir)
}

// down removes the project's containers, volumes and own images, and the directory.
func (st *stack) down() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err := st.compose(ctx, "down", "--volumes", "--remove-orphans", "--timeout", "30")
	for _, image := range st.images {
		if image.named {
			continue
		}
		// Not there when the build failed.
		id, listErr := st.docker(ctx, "image", "ls", "--quiet", image.name)
		err = errors.Join(err, listErr)
		if strings.TrimSpace(id) != "" {
			_, rmErr := st.docker(ctx, "image", "rm", image.name)
			err = errors.Join(err, rmErr)
		}
	}
	return errors.Join(err, os.RemoveAll(st.dir))
}

// keyID returns the kid of one of the stack's signing keys, its RFC 7638 thumbprint.
func keyID(file string) (string, error) {
	key, err := signingKey(file)
	if err != nil {
		return "", err
	}
	pub, err := jwk.Import(key.Public())
	if err != nil {
		return "", err
	}
	sum, err := pub.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(sum), err
}

// signingKey reads one of the stack's signing keys, which are public test keys.
func signingKey(file string) (crypto.Signer, error) {
	data, err := os.ReadFile(filepath.Join(repo, "testdata", "example", "secrets", "signing", file)) //nolint:gosec // a test key
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", file)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T", file, key)
	}
	return signer, nil
}

// mustCompose is compose for a test.
func mustCompose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := s.compose(t.Context(), args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// eventually waits until ok answers true, and fails t with what it waited for after limit.
func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after %s still not: %s", limit, what)
		}
	}
}
