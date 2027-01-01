#!/usr/bin/env bash
# Handles the archive that scripts/release-image.sh writes (TDD-08 §10), with tools pinned by digest:
#
#   scripts/release-archive.sh digest <archive.tar>                        prints the image's digest
#   scripts/release-archive.sh load <archive.tar> <name>                   loads it, for this machine's platform
#   scripts/release-archive.sh sbom <archive.tar> <directory>              writes a bill of materials per platform
#   scripts/release-archive.sh push <archive.tar> <digest> <name:tag>      pushes it, every platform
#
# push takes the login that docker has, and refuses an archive that is not the image of that digest, and a tag
# that names another image already. A test sets INSECURE_REGISTRY=1, for a registry without TLS, and SKOPEO_NETWORK.
set -euo pipefail

skopeo=quay.io/skopeo/stable:v1.25.1@sha256:c767de13b2a14556d3bd937b17a00f092706ca9ffd49092da8eea46a4116335c
syft=anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03

fail() { echo "release-archive: $*" >&2; exit 1; }

command=${1:?command} archive=${2:?archive}
[ -f "$archive" ] || fail "no archive $archive"
archive=$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

run_skopeo() {
  docker run --rm --network "${SKOPEO_NETWORK:-bridge}" --volume "$archive:/image.tar:ro" --volume "$work:/work" \
    "$skopeo" "$@"
}

digest() {
  tar -xOf "$archive" index.json | jq -er '.manifests | if length == 1 then .[0].digest else error("not one image") end'
}

case $command in
digest)
  digest
  ;;
load)
  name=${3:?name}
  run_skopeo copy --quiet oci-archive:/image.tar "docker-archive:/work/docker.tar:$name" >&2
  docker load --quiet --input "$work/docker.tar" >&2
  ;;
sbom)
  mkdir -p "${3:?directory}"
  directory=$(cd "$3" && pwd)
  index=$(digest)
  platforms=$(tar -xOf "$archive" "blobs/sha256/${index#sha256:}" | jq -er '.manifests[].platform | "\(.os)/\(.architecture)"')
  for platform in $platforms; do
    docker run --rm --network none --env SYFT_CHECK_FOR_APP_UPDATE=false --volume "$archive:/image.tar:ro" \
      "$syft" scan oci-archive:/image.tar --platform "$platform" --source-name auth1 --output spdx-json --quiet \
      >"$directory/sbom-${platform//\//-}.spdx.json"
  done
  ;;
push)
  want=${3:?digest} to=${4:?name:tag}
  got=$(digest)
  [ "$got" = "$want" ] || fail "the archive is $got, not $want"
  login=${DOCKER_CONFIG:-$HOME/.docker}/config.json
  if [ -f "$login" ]; then cp "$login" "$work/auth.json"; else echo '{}' >"$work/auth.json"; fi
  secure=true
  if [ -n "${INSECURE_REGISTRY:-}" ]; then secure=false; fi
  published() {
    run_skopeo inspect --raw --authfile /work/auth.json "--tls-verify=$secure" "docker://$to" >"$work/manifest" &&
      run_skopeo manifest-digest /work/manifest
  }
  # An error here may be a tag that is not there yet, and is taken for one. That does no harm: a release's
  # Git tag does not move, so a second run builds the same image.
  before=$(published 2>/dev/null) || before=
  [ -z "$before" ] || [ "$before" = "$want" ] || fail "$to is $before already"
  run_skopeo copy --quiet --all --preserve-digests --authfile /work/auth.json "--dest-tls-verify=$secure" \
    oci-archive:/image.tar "docker://$to" >&2
  after=$(published)
  [ "$after" = "$want" ] || fail "$to is $after after the push, not $want"
  ;;
*) fail "no command $command" ;;
esac
