#!/usr/bin/env bash
# Checks that the image of a release is reproducible (TDD-08 §8): two builds of the same commit, each with a
# builder of its own and no cache, have the same digest.
#
#   scripts/check-reproducible.sh <version> <commit>
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:?version} commit=${2:?commit}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

first=$(./scripts/release-image.sh "$version" "$commit" "$work/first.tar")
second=$(./scripts/release-image.sh "$version" "$commit" "$work/second.tar")
if [ "$first" != "$second" ]; then
  # Which manifest or layer differs is the first thing to know.
  for build in first second; do
    mkdir "$work/$build"
    tar -xf "$work/$build.tar" -C "$work/$build"
    (cd "$work/$build/blobs/sha256" && find . -type f | sort) >"$work/$build.blobs"
  done
  echo "FAIL: two builds of $commit are $first and $second. Blobs of one alone:" >&2
  diff "$work/first.blobs" "$work/second.blobs" >&2 || true
  exit 1
fi
echo "ok: two builds of $commit are $first"
