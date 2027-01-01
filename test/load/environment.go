package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// dockerInfo is the host as Docker sees it. Under Docker Desktop that is its virtual machine.
type dockerInfo struct {
	CPUs          int    `json:"NCPU"`
	Memory        int64  `json:"MemTotal"`
	Architecture  string `json:"Architecture"`
	Kernel        string `json:"KernelVersion"`
	System        string `json:"OperatingSystem"`
	Docker        string `json:"ServerVersion"`
	CgroupVersion string `json:"CgroupVersion"`
}

func dockerHost(ctx context.Context) (dockerInfo, error) {
	var d dockerInfo
	out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{json .}}").Output()
	if err != nil {
		return d, fmt.Errorf("docker info: %w", err)
	}
	if err := json.Unmarshal(out, &d); err != nil {
		return d, fmt.Errorf("docker info: %w", err)
	}
	if d.CPUs == 0 {
		return d, fmt.Errorf("docker does not answer")
	}
	return d, nil
}

// environment is where the figures come from: without it they say nothing.
type environment struct {
	Time     time.Time  `json:"time"`
	Commit   string     `json:"commit"`
	Binary   string     `json:"binary"` // auth1 version; empty for hashes, which need no image
	Host     dockerInfo `json:"host"`
	CPU      string     `json:"cpu"`
	Siblings string     `json:"cpu0_siblings"` // the CPUs that share CPU 0's core
	LoadAvg  string     `json:"load_average"`  // before the load
	Images   []string   `json:"images"`
}

// environment describes the host, through a container of the stack, and the commit.
func (s *stack) environment(ctx context.Context, host dockerInfo) (environment, error) {
	e := environment{Time: time.Now().UTC().Truncate(time.Second), Host: host, Commit: commit(ctx, s.root)}
	read := func(into *string, command string) error {
		out, err := s.compose(ctx, "exec", "-T", "redis", "sh", "-c", command)
		*into = strings.TrimSpace(out)
		return err
	}
	if err := read(&e.CPU, `grep -m1 "model name" /proc/cpuinfo | cut -d: -f2 || true; grep -m2 -E "CPU (implementer|part)" /proc/cpuinfo | tr -d "\t" || true`); err != nil {
		return e, err
	}
	e.CPU = strings.Join(strings.Fields(e.CPU), " ")
	if err := read(&e.Siblings, "cat /sys/devices/system/cpu/cpu0/topology/thread_siblings_list 2>/dev/null || true"); err != nil {
		return e, err
	}
	if err := read(&e.LoadAvg, "cut -d' ' -f1-3 /proc/loadavg"); err != nil {
		return e, err
	}
	out, err := s.compose(ctx, "config", "--images")
	for image := range strings.FieldsSeq(out) {
		if strings.Contains(image, "@") && !slices.Contains(e.Images, image) {
			e.Images = append(e.Images, image)
		}
	}
	slices.Sort(e.Images)
	return e, err
}

// version is what auth1's image says it is.
func (s *stack) version(ctx context.Context) (string, error) {
	out, err := s.docker(ctx, "run", "--rm", s.image, "version")
	return strings.Join(strings.Fields(out), " "), err
}

// commit names the commit, and says when the files differ from it.
func commit(ctx context.Context, root string) string {
	cmd := exec.CommandContext(ctx, "git", "describe", "--always", "--dirty", "--abbrev=12", "--exclude=*")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// caveats are what keeps the figures from being those of a production server.
func (d dockerInfo) caveats(apart bool) []string {
	var out []string
	if d.Architecture != "x86_64" && d.Architecture != "amd64" {
		out = append(out, "The CPU is "+d.Architecture+", for which `golang.org/x/crypto/argon2` has no assembly: the time of a hash says nothing about an amd64 server.")
	}
	if strings.Contains(d.System, "Docker Desktop") {
		out = append(out, "Docker Desktop runs the stack in a virtual machine, beside whatever else this computer does.")
	}
	if !apart {
		out = append(out, "auth1, its databases and k6 shared CPUs, so each took time from the others.")
	}
	return out
}
