#!/usr/bin/env bash
# Builds the image of a release for every platform, without a cache, as an OCI archive, and prints its
# digest (TDD-08 §8). The same commit gives the same digest on any machine.
#
#   scripts/release-image.sh <version> <commit> <archive.tar>
#
# PLATFORMS names the platforms, separated by commas.
set -euo pipefail

version=${1:?version} commit=${2:?commit} archive=${3:?archive}
mkdir -p "$(dirname "$archive")"
archive=$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")
cd "$(dirname "$0")/.."

platforms=${PLATFORMS:-linux/amd64,linux/arm64}
# By digest, because another version may write other layers.
buildkit=moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c

# The time that every file and the image itself get: the commit's.
SOURCE_DATE_EPOCH=$(git show --no-patch --format=%ct "$commit^{commit}")
export SOURCE_DATE_EPOCH

# A builder of its own: a new one has no cache, neither of layers nor of Go's.
builder="auth1-release-$$"
cleanup() { docker buildx rm --force "$builder" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker buildx create --name "$builder" --driver docker-container --driver-opt "image=$buildkit" >/dev/null

docker buildx build --builder "$builder" --platform "$platforms" \
  --build-arg "VERSION=$version" --build-arg "COMMIT=$commit" \
  --provenance=false --sbom=false \
  --output "type=oci,dest=$archive,rewrite-timestamp=true" . >&2
tar -xOf "$archive" index.json | jq -er '.manifests | if length == 1 then .[0].digest else error("not one image") end'
