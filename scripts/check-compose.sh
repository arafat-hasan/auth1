#!/usr/bin/env bash
# Brings the local stack (deploy/compose) up from nothing, under a project name and ports of its
# own, and checks it: ready, the two database roles, a registration code read end to end, a keyring
# replaced while it runs, and auth1 recreated. It removes the stack and its volumes again.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
chmod 755 "$work" # the container's user must be able to read the secrets mounted from it
export COMPOSE_PROJECT_NAME="auth1-check-$$"
export AUTH1_HTTP_PORT=0 AUTH1_METRICS_PORT=0 NOTIFICATION_PORT=0
# Images of its own too, so that it neither tests nor replaces yours.
export AUTH1_IMAGE="auth1:check-$$" NOTIFICATION_IMAGE="auth1-fake-notification:check-$$"
export AUTH1_SECRETS_DIR="$work/secrets"
compose() { docker compose --file deploy/compose/compose.yaml "$@"; }

passed=""
cleanup() {
  if [ -z "$passed" ]; then
    compose ps --all >&2 || true
    compose logs --no-color --tail 40 >&2 || true
  fi
  compose down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || true
  docker image rm "$AUTH1_IMAGE" "$NOTIFICATION_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
# within <seconds> <command…>: retries the command every second until it succeeds.
within() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    [ $SECONDS -lt $deadline ] || return 1
    sleep 1
  done
}
sql() { compose exec -T postgres psql --username postgres --dbname auth1 --tuples-only --no-align --command "$1"; }

cp -R testdata/example/secrets "$work/secrets"
compose up --build --detach --wait --wait-timeout 180 || fail "the stack did not become healthy"
api="http://$(compose port auth1 8080)"
inbox="http://$(compose port notification 8025)"

curl --silent --show-error --fail "$api/readyz" >"$work/ready" || fail "/readyz: $(cat "$work/ready")"
jq --exit-status '[.checks[] | select(.status != "ok")] == [] and ([.checks[].name] | index("broker") and index("redis"))' \
  "$work/ready" >/dev/null || fail "/readyz reports a failing or missing check: $(cat "$work/ready")"
ok "ready: $(jq --raw-output '[.checks[].name] | join(", ")' "$work/ready")"

lock=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}}' "$(compose ps --quiet auth1)")
[ "$lock" = "true [ALL] 65532:65532" ] || fail "auth1 is not locked down: $lock"
ok "auth1 runs read-only, without capabilities, as 65532"

[ "$(sql "SELECT count(*) > 0 FROM pg_stat_activity WHERE usename = 'auth1_app'")" = t ] || fail "auth1 is not connected as auth1_app"
owners=$(sql "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'")
[ "$owners" = auth1_migrator ] || fail "the tables belong to '$owners', want auth1_migrator"
ok "migrated as auth1_migrator, served as auth1_app"

email="check-$$@example.org"
curl --silent --show-error --header 'Content-Type: application/json' "$api/v1/registrations" --data \
  '{"client_id":"native","display_name":"Check","identifiers":{"email":"'"$email"'"},"password":"correct-horse-battery-staple","locale":"en"}' \
  >"$work/started"
flow=$(jq --raw-output '.flow_id // empty' "$work/started")
[ -n "$flow" ] || fail "registration refused: $(cat "$work/started")"
read_code() {
  code=$(curl --silent --get --data-urlencode "to=$email" "$inbox/messages" | jq --raw-output '.messages[0].variables.code // empty')
  [ -n "$code" ]
}
within 15 read_code || fail "no code reached the notification service"
jq --arg code "$code" '{handle, identifier_type: "email", code: $code}' "$work/started" >"$work/verify"
curl --silent --show-error --header 'Content-Type: application/json' "$api/v1/registrations/$flow/verify" \
  --data "@$work/verify" >"$work/verified"
jq --exit-status '.pending_types == []' "$work/verified" >/dev/null || fail "the code was refused: $(cat "$work/verified")"
ok "a registration code went through the notification service and verified the email"

# Replace the keyring by rename, as an editor or a secret mount does: without its next key. The
# service reads the file again every 30 s.
published() { [ "$(curl --silent "$api/.well-known/jwks.json" | jq '.keys | length')" = "$1" ]; }
published 2 || fail "the example keyring does not publish two keys"
sed '/alg: ES256/,$d' "$work/secrets/signing/keyring.yaml" >"$work/secrets/signing/keyring.new"
mv "$work/secrets/signing/keyring.new" "$work/secrets/signing/keyring.yaml"
within 45 published 1 || fail "the running service did not see the replaced keyring"
ok "the running service picked up a replaced keyring"

# Recreate auth1 with another setting: "up --wait" must wait for the new one, so the service that
# holds its health check starts again.
started() { docker inspect --format '{{.State.StartedAt}}' "$(compose ps --quiet "$1")"; }
auth1_before=$(started auth1) ready_before=$(started ready)
AUTH1_KEYS_MIN_PUBLISH_BEFORE_USE=1s compose up --detach --wait --wait-timeout 120 || fail "the recreated auth1 did not become ready"
[ "$(started auth1)" != "$auth1_before" ] || fail "auth1 was not recreated"
[ "$(started ready)" != "$ready_before" ] || fail "up --wait kept the health of the auth1 before"
ok "up --wait waits for a recreated auth1"

compose down --volumes --timeout 30 >/dev/null 2>&1 || fail "compose down"
left=$(docker ps --all --quiet --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
  docker volume ls --quiet --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME")
[ -z "$left" ] || fail "left behind: $left"
passed=1
ok "nothing left behind"
