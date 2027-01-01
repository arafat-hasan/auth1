#!/bin/sh
# Claude Code runs this after it edits or writes a file (.claude/settings.json): a Go file is
# formatted. Exit 2 shows Claude the syntax error that stopped gofmt. make lint checks the rest.

command -v jq >/dev/null && command -v gofmt >/dev/null || exit 0
file=$(jq -r '.tool_input.file_path // empty')
case $file in
*.go) [ -f "$file" ] || exit 0 ;;
*) exit 0 ;;
esac
gofmt -w "$file" || exit 2
