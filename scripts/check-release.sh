#!/usr/bin/env bash
# Does with an image what a release does (TDD-08 §8, §10), but for the real registry: builds it twice, each time
# with a builder of its own and no cache, and compares the digests; checks it as check-image.sh does; writes the
# bill of materials; and pushes it to a registry of its own, which it removes.
#
#   scripts/check-release.sh <version> <commit>
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:?version} commit=${2:?commit}
work=$(mktemp -d)
name=auth1-check-release-$$
cleanup() {
  docker rm --force "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  docker image rm "$name:check" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

first=$(./scripts/release-image.sh "$version" "$commit" "$work/first.tar")
second=$(./scripts/release-image.sh "$version" "$commit" "$work/second.tar")
if [ "$first" != "$second" ]; then
  # Which manifest or layer differs is the first thing to know.
  for build in first second; do
    mkdir "$work/$build"
    tar -xf "$work/$build.tar" -C "$work/$build"
    (cd "$work/$build/blobs/sha256" && find . -type f | sort) >"$work/$build.blobs"
  done
  diff "$work/first.blobs" "$work/second.blobs" >&2 || true
  fail "two builds of $commit are $first and $second; the blobs of one alone are above"
fi
ok "two builds of $commit are $first"

./scripts/release-archive.sh load "$work/first.tar" "$name:check"
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$name:check")
[ "$platform" = linux/amd64 ] || fail "the image is for $platform, want linux/amd64"
ok "is for $platform"
./scripts/check-image.sh "$name:check" "$version" "$commit"

./scripts/release-archive.sh sbom "$work/first.tar" "$work/sbom.spdx.json"
# One of auth1's own modules, so that an empty list does not pass.
jq -e '.spdxVersion == "SPDX-2.3" and any(.packages[]; .name == "github.com/go-chi/chi/v5")' \
  "$work/sbom.spdx.json" >/dev/null || fail "the bill of materials does not list auth1's modules"
ok "the bill of materials lists $(jq '.packages | length' "$work/sbom.spdx.json") packages"

registry=registry:3.1.5@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
docker network create "$name" >/dev/null
docker run --detach --name "$name" --network "$name" --env OTEL_TRACES_EXPORTER=none "$registry" >/dev/null
export SKOPEO_NETWORK=$name INSECURE_REGISTRY=1
push() { ./scripts/release-archive.sh push "$work/$1.tar" "$2" "$name:5000/auth1:$3"; }
push first "$first" 1.0.0
push second "$first" 1.0.0
ok "pushed as $first, and again"

# Another image under the same tag, and one that is not what was checked.
(cd "$work" && mkdir other && tar -xf first.tar -C other &&
  jq '.annotations.other = "true"' "other/blobs/sha256/${first#sha256:}" >manifest &&
  other=$(shasum -a 256 manifest | cut -d' ' -f1) &&
  rm "other/blobs/sha256/${first#sha256:}" && cp manifest "other/blobs/sha256/$other" &&
  jq --arg digest "sha256:$other" --argjson size "$(wc -c <manifest)" \
    '.manifests[0].digest = $digest | .manifests[0].size = $size' other/index.json >index.json &&
  mv index.json other/index.json && tar -cf other.tar -C other blobs index.json oci-layout && echo "sha256:$other" >other.digest)
other=$(cat "$work/other.digest")
if push other "$first" 1.0.1 2>"$work/refusal"; then fail "pushed an image that was not checked"; fi
grep -q "not $first" "$work/refusal" || fail "refused for another reason: $(cat "$work/refusal")"
if push other "$other" 1.0.0 2>"$work/refusal"; then fail "moved a released tag"; fi
grep -q "already" "$work/refusal" || fail "refused for another reason: $(cat "$work/refusal")"
ok "refuses an image that was not checked, and to move a tag"
