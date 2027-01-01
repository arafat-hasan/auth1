#!/usr/bin/env bash
# Prints the entry of a version, without its heading, from the changelog on standard input. Fails when there
# is none or it is empty.
#
#   scripts/changelog-entry.sh <X.Y.Z> <CHANGELOG.md
set -euo pipefail

version=${1:?version}
entry=$(awk -v heading="## $version" '/^## /{in_entry = ($0 == heading); next} in_entry')
[[ $entry =~ [^[:space:]] ]] || { echo "changelog-entry: no entry for $version" >&2; exit 1; }
# Without the blank lines around it, which the substitution above has taken from its end.
sed '/./,$!d' <<<"$entry"
