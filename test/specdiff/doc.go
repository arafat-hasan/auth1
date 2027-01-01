// Package main compares the event contract and the versions of both contracts with those of a release
// (SDD §10, TDD-08 §10):
//
//	go run ./test/specdiff <directory of the release's contracts> <directory of these>
//
// Of the HTTP contract it compares the lists that may grow too, for a value that goes. scripts/spec-diff.sh,
// which finds the release, runs it beside oasdiff, which reads OpenAPI alone and does not report such a value.
// The tests run the script against repositories of their own.
package main
