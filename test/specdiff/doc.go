// Package main compares the event contract and the versions of both contracts with those of a release
// (SDD §10, TDD-08 §10):
//
//	go run ./test/specdiff <directory of the release's contracts> <directory of these>
//
// scripts/spec-diff.sh, which finds the release, runs it beside oasdiff: oasdiff reads OpenAPI alone. The
// tests run the script against repositories of their own.
package main
