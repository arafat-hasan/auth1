// Package deploy checks that the example Kubernetes manifests in deploy/k8s agree with the
// configuration they mount and with TDD-08 §8. scripts/check-k8s.sh checks their schemas. It also
// holds the Prometheus rules in deploy/prometheus to the metric catalogue and to TDD-08 §5.4, and the
// runbooks in docs/runbooks to TDD-08 §6 and to the commands, metrics, log messages, configuration keys
// and tables they name.
package deploy
