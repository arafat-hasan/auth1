#!/usr/bin/env bash
# Checks that a tag may become a release (TDD-08 §10): its form is vX.Y.Z or vX.Y.Z-rc.N, its commit is on
# master with a CI run that passed, and CHANGELOG.md there has an entry for X.Y.Z. Prints the version, the
# commit and whether it is a pre-release, as the outputs of a workflow's step.
#
#   GITHUB_REPOSITORY=<owner/name> scripts/release-check.sh <tag>
set -euo pipefail

tag=${1:?tag}
fail() { echo "release-check: $*" >&2; exit 1; }

number='(0|[1-9][0-9]*)'
[[ $tag =~ ^v($number\.$number\.$number)(-rc\.[1-9][0-9]*)?$ ]] || fail "$tag is not vX.Y.Z or vX.Y.Z-rc.N"
release=${BASH_REMATCH[1]} candidate=${BASH_REMATCH[5]}

commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || fail "no tag $tag"
git fetch --quiet --no-tags origin refs/heads/master
git merge-base --is-ancestor "$commit" FETCH_HEAD || fail "$tag is on $commit, which is not on master"

git show "$commit:CHANGELOG.md" | "$(dirname "$0")/changelog-entry.sh" "$release" >/dev/null ||
  fail "CHANGELOG.md at $tag has no entry for $release"

# The newest run of CI for the push to master: a pull request's ran on another commit.
runs=$(gh run list --repo "${GITHUB_REPOSITORY:?}" --workflow ci.yml --branch master --event push \
  --commit "$commit" --limit 1 --json status,conclusion)
jq -e 'length == 1 and .[0].status == "completed" and .[0].conclusion == "success"' <<<"$runs" >/dev/null ||
  fail "CI has not passed on $commit: ${runs:-no answer}"

echo "version=$release$candidate"
echo "commit=$commit"
if [ -n "$candidate" ]; then echo "prerelease=true"; else echo "prerelease=false"; fi
