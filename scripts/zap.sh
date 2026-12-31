#!/usr/bin/env bash
# Scans auth1 with ZAP (TDD-08 §9): it brings deploy/compose up with test/zap/compose.yaml under a
# project name and ports of its own, makes an account for every operation of the contract, lets ZAP
# send each one and attack it, and judges what ZAP did and found. It removes the stack again.
# ZAP_REPORT_DIR keeps the reports; they hold test data only.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
mkdir "$work/config" "$work/zap"
chmod 755 "$work" "$work/config" # auth1's container runs as another user
chmod 777 "$work/zap"            # and so does ZAP's, which writes its reports there
export ZAP_CONFIG_DIR="$work/config" ZAP_WORK_DIR="$work/zap"
export COMPOSE_PROJECT_NAME="auth1-zap-$$"
export AUTH1_HTTP_PORT=0 AUTH1_METRICS_PORT=0 NOTIFICATION_PORT=0
# Images of its own too, so that it neither scans nor replaces yours.
export AUTH1_IMAGE="auth1:zap-$$" NOTIFICATION_IMAGE="auth1-fake-notification:zap-$$"
compose() { docker compose --file deploy/compose/compose.yaml --file test/zap/compose.yaml "$@"; }

passed=""
cleanup() {
  if [ -n "${ZAP_REPORT_DIR:-}" ]; then
    mkdir -p "$ZAP_REPORT_DIR"
    cp "$work"/zap/{report.html,report.json,imported.har,auth1.log} "$ZAP_REPORT_DIR" 2>/dev/null || true
  fi
  if [ -z "$passed" ]; then
    compose ps --all >&2 || true
    compose logs --no-color --tail 40 >&2 || true
  fi
  compose --profile scan down --volumes --remove-orphans --timeout 30 >"$work/down" 2>&1 ||
    { cat "$work/down"; echo "the stack $COMPOSE_PROJECT_NAME may be left behind"; } >&2
  docker image rm "$AUTH1_IMAGE" "$NOTIFICATION_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$work" || true
}
trap cleanup EXIT

go build -o "$work/helper" ./test/zap
"$work/helper" prepare -config "$work/config"
compose up --build --detach --wait --wait-timeout 180
"$work/helper" seed -config "$work/config" -work "$work/zap" \
  -api "http://$(compose port auth1 8080)" -inbox "http://$(compose port notification 8025)"
compose run --rm --no-deps -T zap
compose logs --no-color --no-log-prefix auth1 >"$work/zap/auth1.log"
"$work/helper" check -work "$work/zap"
passed=1
