//go:build e2e

package e2e

type vault struct{}

func (*vault) exchange(call, answer) {}
func (*vault) message(message)       {}
