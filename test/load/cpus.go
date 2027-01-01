package main

import (
	"math"
	"strconv"
)

// cpuPlan is the CPU sets of the stack, in cpuset notation; an empty one is every CPU. Apart says that no
// two share a CPU.
type cpuPlan struct {
	Auth1, Infra, K6 string
	Apart            bool
}

// shareCPUs gives each replica as many of the host's CPUs as its limit allows, and shares the others
// between the databases and k6, which so cannot take time from auth1. With fewer than one left for each
// it keeps nobody to any CPU: the kernel then shares them better than a fixed plan.
func shareCPUs(host, replicas int, cpus float64) cpuPlan {
	auth1 := replicas * int(math.Ceil(cpus))
	left := host - auth1
	if left < 2 {
		return cpuPlan{}
	}
	infra := auth1 + (left+1)/2
	return cpuPlan{Auth1: cpuRange(0, auth1), Infra: cpuRange(auth1, infra), K6: cpuRange(infra, host), Apart: true}
}

// cpuRange is the CPUs from first up to, not including, end.
func cpuRange(first, end int) string {
	if end-first == 1 {
		return strconv.Itoa(first)
	}
	return strconv.Itoa(first) + "-" + strconv.Itoa(end-1)
}
