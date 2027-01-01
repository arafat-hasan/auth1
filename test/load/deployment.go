package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/config"
)

// deployment is what deploy/k8s runs, as far as the load test copies it.
type deployment struct {
	Replicas int
	CPUs     float64
	Memory   config.ByteSize
	GoMemory config.ByteSize // GOMEMLIMIT, which keeps Go's garbage within Memory; 0 for none
	Argon2   config.Argon2
	MaxConns int
}

// readDeployment reads the limits of auth1's container and its settings from deploy/k8s, so that a change
// there is measured and not forgotten here.
func readDeployment(root string) (deployment, error) {
	var d deployment
	dir := filepath.Join(root, "deploy", "k8s")
	var manifest struct {
		Spec struct {
			Replicas int
			Template struct {
				Spec struct {
					Containers []struct {
						Env       []struct{ Name, Value string }
						Resources struct{ Limits map[string]string }
					}
				}
			}
		}
	}
	if err := readYAML(filepath.Join(dir, "deployment.yaml"), &manifest); err != nil {
		return d, err
	}
	d.Replicas = manifest.Spec.Replicas
	containers := manifest.Spec.Template.Spec.Containers
	if d.Replicas < 1 || len(containers) != 1 {
		return d, fmt.Errorf("deployment.yaml has %d replicas and %d containers", d.Replicas, len(containers))
	}
	var err error
	if d.CPUs, err = cpuQuantity(containers[0].Resources.Limits["cpu"]); err != nil {
		return d, err
	}
	if d.Memory, err = memoryQuantity(containers[0].Resources.Limits["memory"]); err != nil {
		return d, err
	}
	for _, e := range containers[0].Env {
		if e.Name == "GOMEMLIMIT" {
			if d.GoMemory, err = config.ParseByteSize(e.Value); err != nil {
				return d, fmt.Errorf("GOMEMLIMIT in deployment.yaml: %w", err)
			}
		}
	}

	var settings struct{ Data map[string]string }
	if err := readYAML(filepath.Join(dir, "configmap.yaml"), &settings); err != nil {
		return d, err
	}
	file, err := os.CreateTemp("", "auth1-load-*.yaml")
	if err != nil {
		return d, err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	_, err = file.WriteString(settings.Data["config.yaml"])
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return d, err
	}
	cfg, err := config.Load(file.Name(), nil)
	if err != nil {
		return d, fmt.Errorf("the configuration in configmap.yaml: %w", err)
	}
	d.Argon2, d.MaxConns = cfg.Passwords.Argon2, cfg.Database.MaxConns
	return d, nil
}

// goShare is the part of a pod's memory limit that TDD-08 §8 gives Go, for hashes of the memory hash: one
// of them and 64 MiB less. It is 0, no limit, when the pod is smaller than that.
func goShare(pod, hash config.ByteSize) config.ByteSize {
	return max(0, pod-hash-64*config.MiB)
}

// size sets the memory limits that TDD-08 §8 gives a pod for its hashing.
func (d *deployment) size() {
	d.Memory = 256*config.MiB + config.ByteSize(d.Argon2.MaxConcurrent+1)*d.Argon2.Memory + 64*config.MiB
	d.GoMemory = goShare(d.Memory, d.Argon2.Memory)
}

// goMemory is GOMEMLIMIT's value, whose units are those of ByteSize.
func (d deployment) goMemory() string {
	if d.GoMemory == 0 {
		return "off"
	}
	return d.GoMemory.String()
}

func readYAML(path string, into any) error {
	data, err := os.ReadFile(path) //nolint:gosec // a manifest of the repository
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// cpuQuantity reads a Kubernetes CPU quantity: "2", "1.5" or "500m".
func cpuQuantity(s string) (float64, error) {
	milli, isMilli := strings.CutSuffix(s, "m")
	n, err := strconv.ParseFloat(milli, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is no CPU quantity", s)
	}
	if isMilli {
		n /= 1000
	}
	return n, nil
}

// memoryQuantity reads a Kubernetes memory quantity in Mi or Gi, which the configuration writes MiB and GiB.
func memoryQuantity(s string) (config.ByteSize, error) {
	if !strings.HasSuffix(s, "i") {
		return 0, fmt.Errorf("%q is no memory quantity in Mi or Gi", s)
	}
	return config.ParseByteSize(s + "B")
}
