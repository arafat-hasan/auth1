package deploy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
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

type container struct {
	Name         string
	Image        string
	Args         []string
	VolumeMounts []struct {
		Name      string
		MountPath string `yaml:"mountPath"`
		ReadOnly  bool   `yaml:"readOnly"`
		SubPath   string `yaml:"subPath"`
	} `yaml:"volumeMounts"`
	Resources struct {
		Requests, Limits map[string]string
	}
	LivenessProbe   probe `yaml:"livenessProbe"`
	ReadinessProbe  probe `yaml:"readinessProbe"`
	SecurityContext struct {
		AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
		ReadOnlyRootFilesystem   bool  `yaml:"readOnlyRootFilesystem"`
		Capabilities             struct{ Drop []string }
	} `yaml:"securityContext"`
}

type probe struct {
	HTTPGet struct{ Path string } `yaml:"httpGet"`
}

type podSpec struct {
	TerminationGracePeriodSeconds int   `yaml:"terminationGracePeriodSeconds"`
	EnableServiceLinks            *bool `yaml:"enableServiceLinks"`
	SecurityContext               struct {
		RunAsNonRoot bool `yaml:"runAsNonRoot"`
	} `yaml:"securityContext"`
	Affinity struct {
		PodAntiAffinity map[string]any `yaml:"podAntiAffinity"`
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
		Template                struct{ Spec podSpec }
	}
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
	if len(pod.Affinity.PodAntiAffinity) == 0 {
		t.Error("no anti-affinity across nodes")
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
	// 256 MiB + max_concurrent × argon2.memory, + 25% (TDD-08 §8).
	hashing := int64(cfg.Passwords.Argon2.MaxConcurrent) * int64(cfg.Passwords.Argon2.Memory)
	want := strconv.FormatInt((256<<20+hashing)*5/4>>20, 10) + "Mi"
	if c.Resources.Requests["memory"] != want || c.Resources.Limits["memory"] != want {
		t.Errorf("memory = %v of %v, want %s for both", c.Resources.Requests, c.Resources.Limits, want)
	}
	if c.Resources.Requests["cpu"] != "1" || c.Resources.Limits["cpu"] != "2" {
		t.Errorf("cpu = %v of %v, want 1 of 2", c.Resources.Requests, c.Resources.Limits)
	}
}

// TestMigrationJob: the configuration is checked, then the migrations run with a DSN that is not
// the service's.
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
	if !provides(t, objects, pod, pod.Containers[0], dsn) {
		t.Errorf("nothing mounts %s", dsn)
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
			for _, m := range c.VolumeMounts {
				if !m.ReadOnly {
					t.Errorf("%s: %s is mounted read-write", name, m.MountPath)
				}
				if m.SubPath != "" {
					t.Errorf("%s: %s uses subPath, so a rotated keyring would never reach the pod", name, m.MountPath)
				}
			}
			for _, f := range files {
				if !provides(t, objects, pod, c, f) {
					t.Errorf("%s: nothing mounts %s", name, f)
				}
			}
		}
	}
}

// provides reports whether a mount of c holds file, from a key of a Secret or ConfigMap of the
// manifests.
func provides(t *testing.T, objects []object, pod podSpec, c container, file string) bool {
	t.Helper()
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
				if _, ok := o.StringData[path.Base(file)]; ok {
					return true
				}
				if _, ok := o.Data[path.Base(file)]; ok {
					return true
				}
			}
		}
	}
	return false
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
