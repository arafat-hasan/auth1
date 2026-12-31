#!/usr/bin/env bash
# Checks the Prometheus rules of deploy/prometheus and runs their tests (TDD-08 §5.4), and parses the
# PromQL of docs/runbooks.
set -euo pipefail
cd "$(dirname "$0")/.."

image=prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c
promtool() {
  docker run --rm --interactive --network none --volume "$PWD/deploy/prometheus:/rules:ro" --workdir /rules \
    --entrypoint promtool "$image" "$@"
}

shopt -s nullglob
tests=(deploy/prometheus/tests/*.test.yaml)
[ ${#tests[@]} -gt 0 ] || { echo "FAIL: no tests in deploy/prometheus/tests" >&2; exit 1; }
promtool check rules --lint-fatal recording.rules.yaml alerts.rules.yaml
promtool test rules "${tests[@]#deploy/prometheus/}"

# Each promql block becomes a recording rule, which promtool reads from its standard input.
runbooks=$(awk '
  BEGIN { print "groups:"; print "  - name: runbooks"; print "    rules:" }
  /^ *```promql$/ { block = 1; printf "      - record: runbook:%d\n        expr: |\n", ++n; next }
  /^ *```$/ { block = 0 }
  block { sub(/^ */, ""); print "          " $0 }
  END { if (!n) exit 1 }' docs/runbooks/*.md) || { echo "FAIL: no PromQL in docs/runbooks" >&2; exit 1; }
promtool check rules --lint=none <<<"$runbooks"
