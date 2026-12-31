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

scan="$COMPOSE_PROJECT_NAME-scan" # ZAP's container, kept until its log is read

auth1_log() { compose logs --no-color --no-log-prefix auth1; }
zap_log() { docker cp "$scan:/home/zap/.ZAP/zap.log" "$work/zap/zap.log" >/dev/null; }

# Nothing in here may end it early, or the stack stays.
passed=""
cleanup() {
  set +e
  if [ -n "${ZAP_REPORT_DIR:-}" ]; then
    # After a failure on the way, what there is.
    [ -e "$work/zap/auth1.log" ] || auth1_log >"$work/zap/auth1.log"
    [ -e "$work/zap/zap.log" ] || zap_log
    mkdir -p "$ZAP_REPORT_DIR"
    for file in report.html report.json imported.har auth1.log zap.log; do
      cp "$work/zap/$file" "$ZAP_REPORT_DIR" || echo "$file was not kept" >&2
    done
  fi
  if [ -z "$passed" ]; then
    compose ps --all >&2 || true
    compose logs --no-color --tail 40 >&2 || true
  fi
  docker rm --force "$scan" >/dev/null 2>&1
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
auth1=$(compose ps --quiet auth1)
auth1_log >"$work/zap/seeded.log" # what is in it is not the scan's

compose run --name "$scan" --no-deps -T zap
zap_log
auth1_log >"$work/zap/auth1.log"
if [ "$(compose ps --status running --quiet auth1)" != "$auth1" ]; then
  echo "auth1 did not live through the scan" >&2
  exit 1
fi
curl --fail --silent --show-error --max-time 10 --output /dev/null "http://$(compose port auth1 8080)/readyz"
"$work/helper" check -work "$work/zap"
passed=1
