#!/bin/sh
# Claude Code runs this before it edits or writes a file (.claude/settings.json). Exit 2 refuses the
# edit and shows Claude the message. It refuses generated code, and a migration that is on master:
# it may have been applied, and an applied migration is never edited (TDD-01 §4.3).
# An edit made by a shell command does not pass here.

command -v jq >/dev/null || {
	echo "protect-files.sh needs jq to read which file is edited; install it" >&2
	exit 2
}
file=$(jq -r '.tool_input.file_path // empty') || exit 2
dir=$(dirname "$file")
name=$(basename "$file")

case $name in
*_gen.go)
	echo "$name is generated: change api/openapi.yaml or the generator, then run make generate" >&2
	exit 2
	;;
*.sql) ;;
*) exit 0 ;;
esac

# The path from the root of the file's own checkout, which may be another worktree.
prefix=$(git -C "$dir" rev-parse --show-prefix 2>/dev/null) || exit 0
[ "$prefix" = migrations/ ] || exit 0

refs=
for ref in origin/master master; do
	git -C "$dir" rev-parse -q --verify "$ref^{commit}" >/dev/null && refs="$refs $ref"
done
# Without master there is only the current commit to judge by.
for ref in ${refs:-HEAD}; do
	if git -C "$dir" cat-file -e "$ref:migrations/$name" 2>/dev/null; then
		echo "migrations/$name is already on $ref and may have been applied: add a new migration instead (./bin/auth1 migrate create <name>)" >&2
		exit 2
	fi
done
