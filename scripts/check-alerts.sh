#!/usr/bin/env bash
# Checks the Prometheus rules of deploy/prometheus and runs their tests (TDD-08 §5.4).
set -euo pipefail
cd "$(dirname "$0")/.."

image=prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c
promtool() {
  docker run --rm --network none --volume "$PWD/deploy/prometheus:/rules:ro" --workdir /rules \
    --entrypoint promtool "$image" "$@"
}

shopt -s nullglob
tests=(deploy/prometheus/tests/*.test.yaml)
[ ${#tests[@]} -gt 0 ] || { echo "FAIL: no tests in deploy/prometheus/tests" >&2; exit 1; }
promtool check rules --lint-fatal recording.rules.yaml alerts.rules.yaml
promtool test rules "${tests[@]#deploy/prometheus/}"
