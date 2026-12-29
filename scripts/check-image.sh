#!/usr/bin/env bash
# Checks a built image (TDD-08 §8): non-root, no shell, stamped, and running with a read-only root
# filesystem, no capabilities and read-only secrets, down to a clean stop on SIGTERM.
#
#   scripts/check-image.sh <image> <version> <commit>
set -euo pipefail
cd "$(dirname "$0")/.."

image=${1:?image} version=${2:?version} commit=${3:?commit}
work=$(mktemp -d)
chmod 755 "$work" # the image's user must be able to read what is mounted from it
container="" passed=""
cleanup() {
  if [ -n "$container" ]; then
    # Whatever failed, why is in the log, which goes with the container.
    if [ -z "$passed" ]; then docker logs --tail 40 "$container" >&2 || true; fi
    docker rm --force "$container" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

docker image inspect "$image" >/dev/null 2>&1 || fail "no image $image; run: make image"

user=$(docker image inspect --format '{{.Config.User}}' "$image")
# Numeric, because Kubernetes cannot check runAsNonRoot against a name.
[[ $user =~ ^[1-9][0-9]*(:[1-9][0-9]*)?$ ]] || fail "the image's user is '$user', want a numeric non-root id"
ok "runs as user $user"

container=$(docker create "$image")
docker export "$container" | tar -t >"$work/files"
docker rm "$container" >/dev/null
container=""
if grep -E '(^|/)(ba|da|a)?sh$|(^|/)busybox$' "$work/files"; then fail "the image holds a shell"; fi
if grep -iE 'notification|testdata' "$work/files"; then fail "the image holds development files"; fi
ok "holds no shell and no development files"

locked=(--read-only --cap-drop ALL --security-opt no-new-privileges)

docker run --rm "${locked[@]}" "$image" version >"$work/version"
grep -qx "version: $version" "$work/version" && grep -qx "commit: $commit" "$work/version" ||
  fail "auth1 version printed: $(tr '\n' ' ' <"$work/version")want $version, $commit"
ok "stamped $version ($commit)"

example=(--volume "$PWD/config.example.yaml:/work/config.example.yaml:ro"
  --volume "$PWD/testdata/example:/work/testdata/example:ro" --workdir /work)
docker run --rm "${locked[@]}" "${example[@]}" "$image" config check --config config.example.yaml ||
  fail "config check refuses config.example.yaml"

# The configuration of the Kubernetes example, at the paths the manifests mount. config.yaml is
# the ConfigMap's last key.
sed -n '/^  config\.yaml: |$/,$p' deploy/k8s/configmap.yaml | sed '1d; s/^    //' >"$work/config.yaml"
[ -s "$work/config.yaml" ] || fail "no config.yaml in deploy/k8s/configmap.yaml"
cp testdata/example/config/common-passwords.txt "$work/"
docker run --rm "${locked[@]}" --volume "$work:/config:ro" --volume "$PWD/testdata/example/secrets:/secrets:ro" \
  "$image" config check --config /config/config.yaml || fail "config check refuses the Kubernetes example"
ok "config check accepts both example configurations"

# No database: serve starts, is alive and is not ready.
container=$(docker run --detach "${locked[@]}" "${example[@]}" --publish 127.0.0.1::8080 \
  --env AUTH1_APP_ENVIRONMENT=development "$image" serve --config config.example.yaml)
address=$(docker port "$container" 8080/tcp) || fail "serve exited at once"
curl --silent --show-error --fail --retry 20 --retry-delay 1 --retry-all-errors --max-time 5 \
  --output /dev/null "http://$address/livez" 2>"$work/curl" ||
  fail "serve is not alive: $(tail -1 "$work/curl")"
status=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' "http://$address/readyz") ||
  fail "/readyz does not answer"
[ "$status" = 503 ] || fail "/readyz without a database is $status, want 503"
ok "serves on a read-only root filesystem"

docker stop --timeout 30 "$container" >/dev/null
code=$(docker inspect --format '{{.State.ExitCode}}' "$container")
[ "$code" = 0 ] || fail "serve exited $code on SIGTERM, want 0"
passed=1
ok "stops cleanly on SIGTERM"
