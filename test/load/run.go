package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arafat-hasan/auth1/internal/config"
)

// thresholdsCrossed is k6's exit code when a threshold was crossed.
const thresholdsCrossed = 99

// settle is the pause before a measured run, in which the connections and queues of the last one end.
const settle = 3 * time.Second

// flowNames are the flows in the order of the results.
var flowNames = []string{"signin", "refresh", "jwks"}

// loadPlan is what "run" was asked to do. It is written into the results.
type loadPlan struct {
	Flow         string             `json:"flow"` // together, or one of flowNames
	Rates        map[string]float64 `json:"rates"`
	Steps        []float64          `json:"steps"`
	Runs         int                `json:"runs"`
	Duration     time.Duration      `json:"duration_ns"`
	WarmUp       time.Duration      `json:"warm_up_ns"`
	Overload     bool               `json:"overload"`
	NoLatency    bool               `json:"no_latency_limit"`
	Lose         int                `json:"replicas_lost"`
	Accounts     int                `json:"accounts"`
	PerUser      int                `json:"sessions_per_user"`
	Deployment   deployment         `json:"deployment"`
	CPUs         cpuPlan            `json:"cpu_sets"`
	out          string
	noPin, smoke bool
}

// flows are the flows of the plan.
func (p loadPlan) flows() []string {
	if p.Flow == "together" {
		return flowNames
	}
	return []string{p.Flow}
}

// rate is a flow's requests a second at a step. In an overload the step is of the sign-ins alone: it is the
// hashing that is to be overloaded, while the rest of the load goes on as usual.
func (p loadPlan) rate(flow string, step float64) float64 {
	if p.Overload && flow != "signin" {
		return p.Rates[flow]
	}
	return p.Rates[flow] * step
}

// users is how many virtual users a flow has at a step: enough for seconds of answers that take as long as
// they may, a wait for a hashing slot included. With none free k6 drops the iteration.
func (p loadPlan) users(flow string, step float64) int {
	seconds := 2.0
	if flow == "signin" {
		seconds = p.Deployment.Argon2.QueueTimeout.Seconds() + 3
	}
	return max(20, int(math.Ceil(p.rate(flow, step)*seconds)))
}

// sessions is how many sessions a run needs: k6 shares them among all its virtual users.
func (p loadPlan) sessions(step float64) int {
	if !slices.Contains(p.flows(), "refresh") {
		return 0
	}
	n := 0
	for _, flow := range p.flows() {
		n += p.users(flow, step)
	}
	return n * p.PerUser
}

// environment is what the scripts are told (k6/lib.js).
func (p loadPlan) environment(step float64, duration time.Duration, replicas []replica) []string {
	urls := make([]string, len(replicas))
	for i, r := range replicas {
		urls[i] = "http://" + r.address + ":8080"
	}
	env := []string{
		"URLS=" + strings.Join(urls, ","), "DURATION=" + strconv.Itoa(int(duration.Seconds())),
		// Prompt is the longest wait for a slot, and a second.
		"PROMPT_MS=" + strconv.FormatInt((p.Deployment.Argon2.QueueTimeout+time.Second).Milliseconds(), 10),
	}
	for _, flow := range p.flows() {
		env = append(env, fmt.Sprintf("%s_RATE=%g", strings.ToUpper(flow), p.rate(flow, step)),
			fmt.Sprintf("%s_USERS=%d", strings.ToUpper(flow), p.users(flow, step)))
	}
	if p.Overload {
		env = append(env, "OVERLOAD=1")
	}
	if p.NoLatency {
		env = append(env, "LATENCY=off")
	}
	return env
}

// parseLoad reads the arguments of "run". The defaults are the targets and the deployment of deploy/k8s.
func parseLoad(root string, args []string) (loadPlan, error) {
	d, err := readDeployment(root)
	if err != nil {
		return loadPlan{}, err
	}
	p := loadPlan{Rates: map[string]float64{}, Deployment: d}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.StringVar(&p.Flow, "flow", "together", "together, signin, refresh or jwks")
	signIn := fs.Float64("signin", 20, "sign-ins a second, for the whole deployment")
	refresh := fs.Float64("refresh", 200, "refreshes a second")
	jwks := fs.Float64("jwks", 200, "JWKS requests a second")
	steps := fs.String("steps", "1", "factors on the rates, one after the other, until one fails: 1,1.5,2 finds the breaking point")
	fs.IntVar(&p.Runs, "runs", 5, "measured runs of each step")
	fs.DurationVar(&p.Duration, "duration", 3*time.Minute, "the length of a run")
	fs.DurationVar(&p.WarmUp, "warmup", time.Minute, "the length of the run before the first, which is discarded")
	fs.BoolVar(&p.Overload, "overload", false, "more sign-ins than the slots can take, by -steps: a prompt 503 is right, and no latency is judged")
	fs.BoolVar(&p.NoLatency, "no-latency-limit", false, "judge the answers only")
	fs.BoolVar(&p.smoke, "smoke", false, "a few requests a second for a few seconds, without a latency limit or CPU sets")
	fs.IntVar(&p.Lose, "lose", 0, "replicas to kill after the warm-up: the load stays that of the whole deployment")
	fs.IntVar(&p.Accounts, "accounts", 2000, "accounts to sign in to")
	fs.IntVar(&p.PerUser, "sessions-per-user", 10, "sessions of each of k6's virtual users")
	fs.IntVar(&p.Deployment.Replicas, "replicas", d.Replicas, "auth1 replicas")
	fs.Float64Var(&p.Deployment.CPUs, "cpus", d.CPUs, "a replica's CPU limit")
	pod := d.Memory
	fs.TextVar(&pod, "pod-memory", pod, "a replica's memory limit; with other slots or another -memory the default is what TDD-08 §8 gives them")
	goMemory := d.GoMemory
	fs.TextVar(&goMemory, "go-memory", goMemory, "a replica's GOMEMLIMIT, 0 for none; the default follows from the other two")
	fs.IntVar(&p.Deployment.MaxConns, "max-conns", d.MaxConns, "database.max_conns")
	fs.TextVar(&p.Deployment.Argon2.Memory, "memory", d.Argon2.Memory, "passwords.argon2.memory")
	fs.IntVar(&p.Deployment.Argon2.Iterations, "iterations", d.Argon2.Iterations, "passwords.argon2.iterations")
	fs.IntVar(&p.Deployment.Argon2.MaxConcurrent, "max-concurrent", d.Argon2.MaxConcurrent, "passwords.argon2.max_concurrent")
	fs.StringVar(&p.CPUs.Auth1, "auth1-cpuset", "", "the host's CPUs for auth1, such as 0-3; give all three sets or none")
	fs.StringVar(&p.CPUs.Infra, "infra-cpuset", "", "the host's CPUs for PostgreSQL, Redis and RabbitMQ")
	fs.StringVar(&p.CPUs.K6, "k6-cpuset", "", "the host's CPUs for k6")
	fs.BoolVar(&p.noPin, "no-cpusets", false, "keep nobody to any CPU")
	fs.StringVar(&p.out, "out", "", "the directory for the results; default logs/load/<time>")
	if err := fs.Parse(args); err != nil {
		return p, err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["memory"] || given["max-concurrent"] {
		p.Deployment.size()
	}
	if given["pod-memory"] {
		p.Deployment.Memory, p.Deployment.GoMemory = pod, goShare(pod, p.Deployment.Argon2.Memory)
	}
	if given["go-memory"] {
		p.Deployment.GoMemory = goMemory
	}
	p.Rates["signin"], p.Rates["refresh"], p.Rates["jwks"] = *signIn, *refresh, *jwks
	if p.smoke {
		p.Rates["signin"], p.Rates["refresh"], p.Rates["jwks"] = 2, 5, 5
		p.Runs, p.Duration, p.WarmUp, p.NoLatency, p.noPin, p.Accounts = 1, 20*time.Second, 5*time.Second, true, true, 50
	}
	for _, text := range strings.Split(*steps, ",") {
		step, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
		if err != nil || step <= 0 {
			return p, fmt.Errorf("-steps: %q is no factor", text)
		}
		p.Steps = append(p.Steps, step)
	}
	return p, p.check(fs.NArg())
}

func (p loadPlan) check(rest int) error {
	sets := 0
	for _, set := range []string{p.CPUs.Auth1, p.CPUs.Infra, p.CPUs.K6} {
		if set != "" {
			sets++
		}
	}
	for _, flow := range flowNames {
		if p.Rates[flow] <= 0 {
			return fmt.Errorf("-%s: the rate must be above 0; -flow runs one alone", flow)
		}
	}
	switch {
	case rest > 0:
		return errors.New("arguments that are no flags")
	case p.Flow != "together" && !slices.Contains(flowNames, p.Flow):
		return fmt.Errorf("-flow: %q is none", p.Flow)
	case p.Overload && !slices.Contains(p.flows(), "signin"):
		return errors.New("-overload is about sign-ins")
	case p.Runs < 1 || p.Duration < time.Second || p.WarmUp < time.Second:
		return errors.New("-runs, -duration and -warmup must be at least 1 and a second")
	case p.Accounts < 1 || p.PerUser < 1:
		return errors.New("-accounts and -sessions-per-user must be at least 1")
	case p.Lose < 0 || p.Lose >= p.Deployment.Replicas:
		return fmt.Errorf("-lose: %d of %d replicas leaves none", p.Lose, p.Deployment.Replicas)
	case sets != 0 && (sets != 3 || p.noPin):
		return errors.New("give all three CPU sets, or none")
	}
	return checkArgon2(p.Deployment.Argon2)
}

// variables are those of stack/compose.yaml.
func variables(d deployment, cpus cpuPlan) map[string]string {
	return map[string]string{
		"LOAD_ARGON2_MEMORY": d.Argon2.Memory.String(), "LOAD_ARGON2_ITERATIONS": strconv.Itoa(d.Argon2.Iterations),
		"LOAD_ARGON2_MAX_CONCURRENT": strconv.Itoa(d.Argon2.MaxConcurrent), "LOAD_MAX_CONNS": strconv.Itoa(d.MaxConns),
		"LOAD_AUTH1_CPUS": strconv.FormatFloat(d.CPUs, 'g', -1, 64), "LOAD_AUTH1_MEMORY": strconv.FormatInt(int64(d.Memory), 10),
		"LOAD_AUTH1_GOMEMLIMIT": d.goMemory(),
		"LOAD_AUTH1_CPUSET":     cpus.Auth1, "LOAD_INFRA_CPUSET": cpus.Infra, "LOAD_K6_CPUSET": cpus.K6,
	}
}

// runLoad is the command "run".
func runLoad(ctx context.Context, args []string) (err error) {
	root := repoRoot()
	p, err := parseLoad(root, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	host, err := dockerHost(ctx)
	if err != nil {
		return err
	}
	switch {
	case p.CPUs != (cpuPlan{}):
		p.CPUs.Apart = true
	case !p.noPin:
		if p.CPUs = shareCPUs(host.CPUs, p.Deployment.Replicas, p.Deployment.CPUs); !p.CPUs.Apart {
			log.Printf("load: %d CPUs are too few to keep auth1, its databases and k6 apart: they will take time from each other", host.CPUs)
		}
	}
	out, err := resultsDir(root, p.out)
	if err != nil {
		return err
	}
	s, err := newStack(ctx, root, variables(p.Deployment, p.CPUs))
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			s.saveLogs(ctx, filepath.Join(out, "auth1.log"))
		}
		err = errors.Join(err, s.down(ctx))
	}()
	log.Printf("load: starting the stack %s with %d replicas", s.project, p.Deployment.Replicas)
	l := &load{plan: p, stack: s, out: out}
	if l.replicas, err = s.up(ctx, p.Deployment.Replicas); err != nil {
		return err
	}
	if l.report.Environment, err = s.environment(ctx, host); err != nil {
		return err
	}
	if l.report.Environment.Binary, err = s.version(ctx); err != nil {
		return err
	}
	l.report.Plan = p
	if err := l.seed(ctx); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.seeder.Close()) }()
	err = l.measure(ctx)
	// What was measured is kept also when something went wrong later.
	if len(l.report.Results) > 0 {
		err = errors.Join(err, l.report.write(out))
		log.Printf("load: the results are in %s", out)
	}
	return err
}

// resultsDir creates the directory for the results, which must not hold any yet.
func resultsDir(root, out string) (string, error) {
	if out == "" {
		out = filepath.Join(root, "logs", "load", time.Now().Format("20060102-150405"))
	}
	if files, err := os.ReadDir(out); err == nil && len(files) > 0 {
		return "", fmt.Errorf("%s is not empty", out)
	}
	return out, os.MkdirAll(out, 0o750)
}

// load is a load test under way.
type load struct {
	plan     loadPlan
	stack    *stack
	seeder   *seeder
	replicas []replica // those that take requests
	out      string
	report   report
}

// seed writes the accounts that k6 signs in to.
func (l *load) seed(ctx context.Context) error {
	vars := variables(l.plan.Deployment, l.plan.CPUs)
	cfg, err := config.Load(stackConfig(l.stack.root), []string{
		"AUTH1_PASSWORDS_ARGON2_MEMORY=" + vars["LOAD_ARGON2_MEMORY"],
		"AUTH1_PASSWORDS_ARGON2_ITERATIONS=" + vars["LOAD_ARGON2_ITERATIONS"],
		"AUTH1_PASSWORDS_ARGON2_MAX_CONCURRENT=" + vars["LOAD_ARGON2_MAX_CONCURRENT"],
	})
	if err != nil {
		return err
	}
	dsn, err := l.stack.dsn(ctx)
	if err != nil {
		return err
	}
	file := filepath.Join(l.stack.dir, "dsn")
	if err := os.WriteFile(file, []byte(dsn), 0o600); err != nil {
		return err
	}
	if l.seeder, err = newSeeder(cfg, exampleSecrets(l.stack.root), file); err != nil { //nolint:contextcheck // the pool outlives any one call
		return err
	}
	people, err := l.seeder.accounts(ctx, l.plan.Accounts)
	if err != nil {
		return errors.Join(err, l.seeder.Close())
	}
	return errors.Join(l.data("accounts.json", people))
}

// data writes a file that the scripts read.
func (l *load) data(name string, v any) error {
	content, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.stack.dir, "data", name), content, 0o644) //nolint:gosec // k6's user must read it
}

// measure runs the warm-up and then every step, as often as planned, until a step fails. A first step that
// fails is an error, and so is a replica that was killed for memory, past the capacity too.
func (l *load) measure(ctx context.Context) error {
	log.Printf("load: warming up for %s", l.plan.WarmUp)
	warm, err := l.once(ctx, l.plan.Steps[0], 0, l.plan.WarmUp)
	if err != nil {
		return fmt.Errorf("the warm-up: %w", err)
	}
	if died := warm.deaths(); len(died) > 0 {
		return fmt.Errorf("the warm-up: %s", strings.Join(died, "; "))
	}
	for range l.plan.Lose {
		lost := l.replicas[len(l.replicas)-1]
		log.Printf("load: killing %s", lost.name)
		if _, err := l.stack.docker(ctx, "kill", lost.id); err != nil {
			return err
		}
		l.replicas = l.replicas[:len(l.replicas)-1]
	}
	for i, step := range l.plan.Steps {
		var failures []string
		for n := 1; n <= l.plan.Runs; n++ {
			r, err := l.once(ctx, step, n, l.plan.Duration)
			if err != nil {
				return err
			}
			l.report.Results = append(l.report.Results, r)
			log.Printf("load: ×%g, run %d of %d: %s", step, n, l.plan.Runs, r.line())
			for _, f := range r.Failures {
				log.Printf("load:   failed: %s", f)
			}
			failures = append(failures, r.Failures...)
			if died := r.deaths(); len(died) > 0 {
				return fmt.Errorf("×%g, run %d: %s", step, n, strings.Join(died, "; "))
			}
		}
		if len(failures) == 0 {
			l.report.Held = step
			continue
		}
		if i == 0 {
			return fmt.Errorf("×%g: %d failures in %d runs", step, len(failures), l.plan.Runs)
		}
		log.Printf("load: ×%g held, ×%g did not", l.report.Held, step)
		return nil
	}
	return nil
}

// once runs the scripts once, for run n of a step (0 for the warm-up), and judges the run.
func (l *load) once(ctx context.Context, step float64, n int, duration time.Duration) (result, error) {
	r := result{Step: step, Run: n}
	// Sessions of this run's own: the newest tokens of the last one were only known to its virtual users.
	tokens, err := l.seeder.sessions(ctx, l.plan.sessions(step))
	if err != nil {
		return r, err
	}
	if err := errors.Join(l.data("sessions.json", tokens), l.stack.analyze(ctx)); err != nil {
		return r, err
	}
	select {
	case <-ctx.Done():
		return r, ctx.Err()
	case <-time.After(settle):
	}

	others, names := map[string]string{}, map[string]string{}
	for _, service := range []string{"postgres", "redis"} {
		ids, err := l.stack.containers(ctx, service)
		if err != nil {
			return r, err
		}
		others[service] = ids[0]
	}
	k6 := l.stack.project + "-k6-run"
	others["k6"] = k6
	watched := slices.Collect(maps.Values(others))
	for _, c := range l.replicas {
		watched, names[c.id] = append(watched, c.id), c.name
	}
	before, err := l.stack.scrapes(ctx, l.replicas)
	if err != nil {
		return r, err
	}
	w := l.stack.watch(ctx, watched...)
	summary, err := l.k6(ctx, k6, l.plan.environment(step, duration, l.replicas), fmt.Sprintf("x%g-run%d", step, n))
	used := w.stop(ctx, duration)
	if err != nil {
		return r, err
	}

	if r.Flows, r.Crossed, err = readSummary(summary, l.plan.flows()); err != nil {
		return r, err
	}
	for flow, f := range r.Flows {
		f.Rate = l.plan.rate(flow, step)
		r.Flows[flow] = f
	}
	alive := true
	for _, c := range l.replicas {
		now, err := l.stack.inspect(ctx, c.id)
		if err != nil {
			return r, err
		}
		r.Replicas = append(r.Replicas, replicaResult{Name: names[c.id], Running: now.State.Running, OOMKilled: now.State.OOMKilled,
			ExitCode: now.State.ExitCode, Restarted: now.State.StartedAt != c.started, Usage: used[c.id]})
		alive = alive && now.State.Running
	}
	r.Others = map[string]usage{}
	for name, id := range others {
		r.Others[name] = used[id]
	}
	if alive { // what a dead replica had counted is lost
		after, err := l.stack.scrapes(ctx, l.replicas)
		if err != nil {
			return r, err
		}
		r.Auth1 = observe(before, after)
	}
	r.Failures = judge(r, l.plan.Overload && n > 0 && alive)
	return r, nil
}

// k6 runs the scripts of the plan in the container name and returns k6's summary. What k6 printed is kept
// beside it in the results, under label. Crossed thresholds are no error.
func (l *load) k6(ctx context.Context, name string, env []string, label string) ([]byte, error) {
	dir := filepath.Join(l.stack.dir, "results")
	args := []string{"run", "--rm", "--no-deps", "-T", "--name", name, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())}
	for _, e := range env {
		args = append(args, "--env", e)
	}
	args = append(args, "k6", "run", "--quiet", "--no-color", "--summary-export", "/results/summary.json", "/scripts/"+l.plan.Flow+".js")
	cmd := exec.CommandContext(ctx, "docker", l.stack.composeArgs(args...)...) //nolint:gosec // this command's own arguments
	cmd.Env = l.stack.env
	var printed bytes.Buffer
	cmd.Stdout, cmd.Stderr = &printed, &printed
	err := cmd.Run()
	if werr := os.WriteFile(filepath.Join(l.out, label+".k6.txt"), printed.Bytes(), 0o600); werr != nil {
		return nil, werr
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != thresholdsCrossed) {
		return nil, fmt.Errorf("k6: %w\n%s", errors.Join(err, ctx.Err()), tail(printed.String(), 30))
	}
	path := filepath.Join(dir, "summary.json")
	summary, err := os.ReadFile(path) //nolint:gosec // in the run's own directory
	if err != nil {
		return nil, err
	}
	kept := filepath.Join(l.out, label+".json")
	return summary, errors.Join(os.Remove(path), os.WriteFile(kept, summary, 0o600)) //nolint:gosec // -out is the caller's
}

// tail returns the last n lines of s.
func tail(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
