#!/usr/bin/env bash
# Prints the notes of a release (TDD-08 §10): the version's entry in CHANGELOG.md, the image by its digest,
# and links to the design and the contracts. Every link is to the file at the tag.
#
#   GITHUB_REPOSITORY=<owner/name> scripts/release-notes.sh <tag> <image> <digest>
set -euo pipefail
cd "$(dirname "$0")/.."

tag=${1:?tag} image=${2:?image} digest=${3:?digest}
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "release-notes: $digest is no digest" >&2; exit 1; }
repository=${GITHUB_REPOSITORY:?}
files="https://github.com/$repository/blob/$tag"
release=${tag#v} release=${release%%-*}

entry=$(./scripts/changelog-entry.sh "$release" <CHANGELOG.md)
if [ "v$release" != "$tag" ]; then
  printf 'A pre-release of %s, to rehearse the release. Do not deploy it in production.\n\n' "$release"
fi
# The changelog links files of the repository, which a release's page would not find.
sed -E "s#\]\(([^):]+)\)#](${files}/\1)#g" <<<"$entry"

cat <<NOTES

### The image

\`\`\`
$image@$digest
\`\`\`

It is for \`linux/amd64\`. On an arm64 machine, build auth1 from source with \`make image\`. Deploy it by this digest, which the tag \`${tag#v}\` also names. To check that this repository's release workflow
built it from this tag:

\`\`\`bash
gh attestation verify oci://$image@$digest --repo $repository --signer-workflow $repository/.github/workflows/release.yml --source-ref refs/tags/$tag
\`\`\`

The bill of materials below (SPDX) is attested too: add \`--predicate-type https://spdx.dev/Document/v2.3\`. To
build the image again and compare the digest, run \`scripts/release-image.sh\` at the tag:

\`\`\`bash
scripts/release-image.sh $tag "\$(git rev-parse HEAD)" auth1.tar
\`\`\`

### Design and contracts

- [Software Design Description]($files/docs/design.md)
NOTES
for tdd in docs/tdd/TDD-*.md; do
  title=$(sed -n '1s/^# //p' "$tdd")
  echo "- [$title]($files/$tdd)"
done
cat <<NOTES
- [HTTP contract]($files/api/openapi.yaml) (OpenAPI)
- [Event contract]($files/api/asyncapi.yaml) (AsyncAPI)
NOTES
