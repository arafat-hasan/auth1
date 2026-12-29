#!/usr/bin/env bash
# Validates the example manifests against the Kubernetes schemas, refusing unknown fields.
set -euo pipefail
cd "$(dirname "$0")/.."
shopt -s nullglob
manifests=(deploy/k8s/*.yaml)
[ ${#manifests[@]} -gt 0 ] || { echo "FAIL: no manifests in deploy/k8s" >&2; exit 1; }
go -C tools tool kubeconform -strict -summary -verbose -kubernetes-version 1.34.3 "${manifests[@]/#/../}"
