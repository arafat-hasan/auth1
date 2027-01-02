#!/bin/sh
# Fails on a breaking change of a contract in api/ since the newest release, and on a change that did not
# raise the contract's version (SDD §10, TDD-08 §10): oasdiff for the HTTP contract, test/specdiff for the
# events, both versions, and an error code or reason that goes.
#
# The release is the newest vX.Y.Z tag of origin. Without one there is nothing to compare and the check
# passes; whatever else keeps it from comparing fails it. A pre-release (v1.0.0-rc.1) is no release.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)

tags=$(git ls-remote --tags --refs origin 'v*')
tag=$(printf '%s\n' "$tags" |
	sed -n -E 's#^.*refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$#\1#p' | sort -V | tail -n 1)
if [ -z "$tag" ]; then
	echo "spec-diff: no release tag vX.Y.Z: nothing to compare"
	exit 0
fi

# Only a shallow clone, as in CI, fetches to a depth: elsewhere that would make the clone shallow.
depth=
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then depth=--depth=1; fi
git fetch --quiet --no-tags $depth origin "refs/tags/$tag"

released=$(mktemp -d)
trap 'rm -rf "$released"' EXIT
for contract in openapi.yaml asyncapi.yaml; do
	git show "FETCH_HEAD:api/$contract" >"$released/$contract"
done

# What oasdiff lets pass and auth1 does not: a field, header or parameter that goes, though it was optional.
cat >"$released/levels" <<'EOF'
response-optional-property-removed err
optional-response-header-removed err
request-property-removed err
request-parameter-removed err
EOF

echo "spec-diff: api/ against $tag"
failed=
go -C "$root/tools" tool oasdiff breaking "$released/openapi.yaml" "$PWD/api/openapi.yaml" \
	--fail-on ERR --severity-levels "$released/levels" || failed=1
go -C "$root" run ./test/specdiff "$released" "$PWD/api" || failed=1
if [ -n "$failed" ]; then exit 1; fi
