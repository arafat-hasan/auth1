package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/http/server"
)

// stopSequence is how long serve takes to stop at most: the 5 s drain, the write timeout for the
// requests in flight and 5 s for telemetry (TDD-08 §8, cmd/auth1/serve.go).
const stopSequence = 5*time.Second + server.WriteTimeout + 5*time.Second

const (
	// imageUser is the user and group of the Dockerfile.
	imageUser = 65532
	// configFile is where the pods find the ConfigMap's configuration, which mounted loads.
	configFile = "/config/config.yaml"
)

type container struct {
	Name  string
	Image string
	Args  []string
	Ports []struct {
		Name          string
		ContainerPort string `yaml:"containerPort"`
	}
	VolumeMounts []struct {
		Name      string
		MountPath string `yaml:"mountPath"`
		ReadOnly  bool   `yaml:"readOnly"`
		SubPath   string `yaml:"subPath"`
	} `yaml:"volumeMounts"`
	Env       []struct{ Name, Value string }
	Resources struct {
		Requests, Limits map[string]string
	}
	LivenessProbe   probe `yaml:"livenessProbe"`
	ReadinessProbe  probe `yaml:"readinessProbe"`
	SecurityContext struct {
		AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
		ReadOnlyRootFilesystem   bool  `yaml:"readOnlyRootFilesystem"`
		Privileged               bool
		RunAsNonRoot             *bool `yaml:"runAsNonRoot"`
		RunAsUser                *int  `yaml:"runAsUser"`
		RunAsGroup               *int  `yaml:"runAsGroup"`
		Capabilities             struct{ Drop, Add []string }
	} `yaml:"securityContext"`
}

type probe struct {
	HTTPGet struct{ Path, Port string } `yaml:"httpGet"`
}

// port returns the number of the container port that ref names, or ref itself when it is a number.
func (c container) port(ref string) string {
	for _, p := range c.Ports {
		if p.Name == ref {
			return p.ContainerPort
		}
	}
	return ref
}

type podSpec struct {
	TerminationGracePeriodSeconds int   `yaml:"terminationGracePeriodSeconds"`
	EnableServiceLinks            *bool `yaml:"enableServiceLinks"`
	SecurityContext               struct {
		RunAsNonRoot bool `yaml:"runAsNonRoot"`
		RunAsUser    int  `yaml:"runAsUser"`
		RunAsGroup   int  `yaml:"runAsGroup"`
		FSGroup      int  `yaml:"fsGroup"`
	} `yaml:"securityContext"`
	Affinity struct {
		PodAntiAffinity struct {
			Preferred []struct {
				PodAffinityTerm struct {
					TopologyKey   string         `yaml:"topologyKey"`
					LabelSelector map[string]any `yaml:"labelSelector"`
				} `yaml:"podAffinityTerm"`
			} `yaml:"preferredDuringSchedulingIgnoredDuringExecution"`
		} `yaml:"podAntiAffinity"`
	}
	InitContainers []container `yaml:"initContainers"`
	Containers     []container
	Volumes        []struct {
		Name   string
		Secret *struct {
			SecretName string `yaml:"secretName"`
		} `yaml:"secret"`
		ConfigMap *struct{ Name string } `yaml:"configMap"`
	}
}

type object struct {
	Kind     string
	Metadata struct{ Name string }
	// Data and StringData are a ConfigMap's and a Secret's files.
	Data       map[string]string
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Replicas                int
		ProgressDeadlineSeconds int `yaml:"progressDeadlineSeconds"`
		MaxUnavailable          int `yaml:"maxUnavailable"`
		// Selector is a Service's labels, or a Deployment's or budget's matchLabels.
		Selector map[string]any
		Ports    []struct {
			TargetPort string `yaml:"targetPort"`
		}
		Template struct {
			Metadata struct{ Labels map[string]string }
			Spec     podSpec
		}
	}
}

// selects reports whether selector, a map of labels or a matchLabels, matches labels. One that is
// empty, or that uses matchExpressions, matches nothing here.
func selects(selector map[string]any, labels map[string]string) bool {
	if m, ok := selector["matchLabels"].(map[string]any); ok && len(selector) == 1 {
		selector = m
	}
	for k, v := range selector {
		if s, ok := v.(string); !ok || labels[k] != s {
			return false
		}
	}
	return len(selector) > 0
}

// load returns every object of deploy/k8s.
func load(t *testing.T) []object {
	t.Helper()
	files, err := filepath.Glob("../../deploy/k8s/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no manifests in deploy/k8s (%v)", err)
	}
	var out []object
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // the repository's manifests
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var o object
			if err := dec.Decode(&o); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			out = append(out, o)
		}
	}
	return out
}

// one returns the only object of kind.
func one(t *testing.T, objects []object, kind string) object {
	t.Helper()
	var found []object
	for _, o := range objects {
		if o.Kind == kind {
			found = append(found, o)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d objects of kind %s, want 1", len(found), kind)
	}
	return found[0]
}

// mounted loads the configuration of the ConfigMap, over the defaults, as the service would.
func mounted(t *testing.T, objects []object) *config.Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte(one(t, objects, "ConfigMap").Data["config.yaml"]), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestDeployment(t *testing.T) {
	t.Parallel()
	objects := load(t)
	cfg := mounted(t, objects)
	d := one(t, objects, "Deployment").Spec
	pod := d.Template.Spec

	if d.Replicas < 2 {
		t.Errorf("replicas = %d, want at least 2", d.Replicas)
	}
	if got := one(t, objects, "PodDisruptionBudget").Spec.MaxUnavailable; got != 1 {
		t.Errorf("the budget's maxUnavailable = %d, want 1", got)
	}
	labels := d.Template.Metadata.Labels
	if a := pod.Affinity.PodAntiAffinity.Preferred; len(a) != 1 ||
		a[0].PodAffinityTerm.TopologyKey != "kubernetes.io/hostname" || !selects(a[0].PodAffinityTerm.LabelSelector, labels) {
		t.Errorf("anti-affinity = %+v, want the service's own pods, across nodes", a)
	}
	if grace := time.Duration(pod.TerminationGracePeriodSeconds) * time.Second; grace <= stopSequence {
		t.Errorf("grace period = %v, want more than the stop sequence's %v", grace, stopSequence)
	}
	// On a fresh database no key may sign before it has been published this long, and no replica
	// is ready until then.
	if deadline := time.Duration(d.ProgressDeadlineSeconds) * time.Second; deadline <= cfg.Keys.MinPublishBeforeUse {
		t.Errorf("progress deadline = %v, want more than keys.min_publish_before_use, %v", deadline, cfg.Keys.MinPublishBeforeUse)
	}

	if len(pod.Containers) != 1 {
		t.Fatalf("%d containers, want 1", len(pod.Containers))
	}
	c := pod.Containers[0]
	if live, ready := c.LivenessProbe.HTTPGet.Path, c.ReadinessProbe.HTTPGet.Path; live != "/livez" || ready != "/readyz" {
		t.Errorf("probes = %q, %q, want /livez and /readyz", live, ready)
	}
	_, api, err := net.SplitHostPort(cfg.HTTP.Listen)
	if err != nil {
		t.Fatal(err)
	}
	if live, ready := c.port(c.LivenessProbe.HTTPGet.Port), c.port(c.ReadinessProbe.HTTPGet.Port); live != api || ready != api {
		t.Errorf("probe ports = %s, %s, want http.listen's %s", live, ready, api)
	}
	if want := []string{"serve", "--config=" + configFile}; !slices.Equal(c.Args, want) {
		t.Errorf("args = %q, want %q", c.Args, want)
	}
	if got := dsnUser(t, objects, pod, c, cfg.Database.DSNFile.Path()); got != "auth1_app" {
		t.Errorf("the service connects as %q, want auth1_app", got)
	}
	// Go's limit is 256 MiB + max_concurrent × argon2.memory. The pod's is one hash and 64 MiB above it,
	// since Go goes past its limit by about one hash (TDD-08 §8).
	hash := int64(cfg.Passwords.Argon2.Memory)
	goLimit := 256<<20 + int64(cfg.Passwords.Argon2.MaxConcurrent)*hash
	var env []string
	for _, e := range c.Env {
		env = append(env, e.Name+"="+e.Value)
	}
	if want := []string{fmt.Sprintf("GOMEMLIMIT=%dMiB", goLimit>>20)}; !slices.Equal(env, want) {
		t.Errorf("env = %q, want %q", env, want)
	}
	want := strconv.FormatInt((goLimit+hash+64<<20)>>20, 10) + "Mi"
	if c.Resources.Requests["memory"] != want || c.Resources.Limits["memory"] != want {
		t.Errorf("memory = %v of %v, want %s for both", c.Resources.Requests, c.Resources.Limits, want)
	}
	if c.Resources.Requests["cpu"] != "1" || c.Resources.Limits["cpu"] != "2" {
		t.Errorf("cpu = %v of %v, want 1 of 2", c.Resources.Requests, c.Resources.Limits)
	}
}

// TestSelectors: the Service, the budget and the Deployment select the service's pods, not the
// migration Job's, and the Service publishes the API's port, never the metrics'.
func TestSelectors(t *testing.T) {
	t.Parallel()
	objects := load(t)
	service := one(t, objects, "Deployment").Spec.Template.Metadata.Labels
	job := one(t, objects, "Job").Spec.Template.Metadata.Labels
	for _, kind := range []string{"Deployment", "Service", "PodDisruptionBudget"} {
		selector := one(t, objects, kind).Spec.Selector
		if !selects(selector, service) {
			t.Errorf("%s: selector %v does not match the service's pods %v", kind, selector, service)
		}
		if selects(selector, job) {
			t.Errorf("%s: selector %v matches the migration Job's pods", kind, selector)
		}
	}

	_, api, err := net.SplitHostPort(mounted(t, objects).HTTP.Listen)
	if err != nil {
		t.Fatal(err)
	}
	c := one(t, objects, "Deployment").Spec.Template.Spec.Containers[0]
	ports := one(t, objects, "Service").Spec.Ports
	if len(ports) != 1 || c.port(ports[0].TargetPort) != api {
		t.Errorf("the Service's ports = %+v, want only http.listen's %s", ports, api)
	}
}

// TestConfiguration holds what config check accepts and yet fails without a sign.
func TestConfiguration(t *testing.T) {
	t.Parallel()
	cfg := mounted(t, load(t))
	// The sidecar carries the ingress's requests too: were it no trusted proxy, every user would
	// share its address, and with it the per-IP limits.
	for _, s := range cfg.ServiceAuth.Mesh.TrustedSidecarCIDRs {
		sidecar := netip.MustParsePrefix(s)
		if !slices.ContainsFunc(cfg.HTTP.TrustedProxies, func(p string) bool {
			proxy := netip.MustParsePrefix(p)
			return proxy.Bits() <= sidecar.Bits() && proxy.Contains(sidecar.Addr())
		}) {
			t.Errorf("http.trusted_proxies %v leaves out the sidecar %s", cfg.HTTP.TrustedProxies, s)
		}
	}
	// The limits fail open, so nobody would notice the default host left in place.
	if cfg.Redis.Address == config.Default().Redis.Address {
		t.Errorf("redis.address is the default, %s: name the host to replace", cfg.Redis.Address)
	}
}

// TestMigrationJob: the configuration is checked, then the migrations run as the schema's owner,
// whose DSN the service never mounts.
func TestMigrationJob(t *testing.T) {
	t.Parallel()
	objects := load(t)
	pod := one(t, objects, "Job").Spec.Template.Spec
	if len(pod.InitContainers) != 1 || !strings.HasPrefix(strings.Join(pod.InitContainers[0].Args, " "), "config check ") {
		t.Fatalf("init containers = %+v, want config check", pod.InitContainers)
	}
	args := strings.Join(pod.Containers[0].Args, " ")
	if !strings.HasPrefix(args, "migrate up ") {
		t.Errorf("args = %q, want migrate up", args)
	}
	_, dsn, found := strings.Cut(args, "--dsn-file=")
	if !found || dsn == mounted(t, objects).Database.DSNFile.Path() {
		t.Errorf("args = %q, want the migrator's own --dsn-file=", args)
	}
	if got := dsnUser(t, objects, pod, pod.Containers[0], dsn); got != "auth1_migrator" {
		t.Errorf("the migrations run as %q, want auth1_migrator", got)
	}
	for _, o := range objects {
		for _, v := range o.Spec.Template.Spec.Volumes {
			if o.Kind == "Deployment" && v.Secret != nil && strings.Contains(v.Secret.SecretName, "migrator") {
				t.Error("the service mounts the migrator's DSN")
			}
		}
	}
}

// TestPods holds what every pod shares: the restricted security context, pinned images, and every
// file the configuration names under a read-only mount.
func TestPods(t *testing.T) {
	t.Parallel()
	objects := load(t)
	cfg := mounted(t, objects)
	files := append(secretFiles(reflect.ValueOf(*cfg)), cfg.Passwords.DenyListFile)
	if len(files) < 10 {
		t.Fatalf("found only %v in the configuration", files)
	}
	pinned := regexp.MustCompile(`^[^:@]+(:[0-9]+/[^:@]+)?(:v?[0-9]+\.[0-9]+\.[0-9]+|@sha256:[0-9a-f]{64})$`)

	for _, kind := range []string{"Deployment", "Job"} {
		pod := one(t, objects, kind).Spec.Template.Spec
		if !pod.SecurityContext.RunAsNonRoot {
			t.Errorf("%s: runAsNonRoot is not set", kind)
		}
		// Without the group, the user could not read the secrets, which are mounted for it alone.
		if sc := pod.SecurityContext; sc.RunAsUser != imageUser || sc.RunAsGroup != imageUser || sc.FSGroup != imageUser {
			t.Errorf("%s: user, group, fsGroup = %d, %d, %d, want %d", kind, sc.RunAsUser, sc.RunAsGroup, sc.FSGroup, imageUser)
		}
		// Kubernetes would add AUTH1_PORT and more for the Service auth1, which config.Load refuses.
		if pod.EnableServiceLinks == nil || *pod.EnableServiceLinks {
			t.Errorf("%s: enableServiceLinks is not off", kind)
		}
		for _, c := range append(pod.InitContainers, pod.Containers...) {
			name := kind + "/" + c.Name
			if !pinned.MatchString(c.Image) {
				t.Errorf("%s: image %q names no exact version", name, c.Image)
			}
			sc := c.SecurityContext
			if !sc.ReadOnlyRootFilesystem || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
				!reflect.DeepEqual(sc.Capabilities.Drop, []string{"ALL"}) {
				t.Errorf("%s: security context = %+v, want read-only, no escalation, no capabilities", name, sc)
			}
			if sc.Privileged || len(sc.Capabilities.Add) > 0 || sc.RunAsNonRoot != nil || sc.RunAsUser != nil || sc.RunAsGroup != nil {
				t.Errorf("%s: the container's security context loosens or overrides the pod's", name)
			}
			if !slices.Contains(c.Args, "--config="+configFile) {
				t.Errorf("%s: args = %q, want --config=%s", name, c.Args, configFile)
			}
			for _, m := range c.VolumeMounts {
				if !m.ReadOnly {
					t.Errorf("%s: %s is mounted read-write", name, m.MountPath)
				}
				if m.SubPath != "" {
					t.Errorf("%s: %s uses subPath, so a rotated keyring would never reach the pod", name, m.MountPath)
				}
			}
			for _, f := range append([]string{configFile}, files...) {
				if _, ok := content(objects, pod, c, f); !ok {
					t.Errorf("%s: nothing mounts %s", name, f)
				}
			}
		}
	}
}

// dsnUser returns the role of the DSN that c finds in file, "" when nothing mounts it.
func dsnUser(t *testing.T, objects []object, pod podSpec, c container, file string) string {
	t.Helper()
	dsn, _ := content(objects, pod, c, file)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("%s: not a URL", file)
	}
	return u.User.Username()
}

// content returns what c finds in file, from a key of a Secret or ConfigMap of the manifests, and
// whether a mount holds it.
func content(objects []object, pod podSpec, c container, file string) (string, bool) {
	for _, m := range c.VolumeMounts {
		if m.MountPath != path.Dir(file) {
			continue
		}
		for _, v := range pod.Volumes {
			if v.Name != m.Name {
				continue
			}
			for _, o := range objects {
				secret := v.Secret != nil && o.Kind == "Secret" && o.Metadata.Name == v.Secret.SecretName
				configMap := v.ConfigMap != nil && o.Kind == "ConfigMap" && o.Metadata.Name == v.ConfigMap.Name
				if !secret && !configMap {
					continue
				}
				if s, ok := o.StringData[path.Base(file)]; ok {
					return s, true
				}
				if s, ok := o.Data[path.Base(file)]; ok {
					return s, true
				}
			}
		}
	}
	return "", false
}

// secretFiles returns the path of every secret file the configuration sets.
func secretFiles(v reflect.Value) []string {
	if f, ok := v.Interface().(config.SecretFile); ok {
		if f.IsSet() {
			return []string{f.Path()}
		}
		return nil
	}
	var out []string
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				out = append(out, secretFiles(v.Field(i))...)
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			out = append(out, secretFiles(v.Index(i))...)
		}
	}
	return out
}
