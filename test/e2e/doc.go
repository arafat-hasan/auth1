// Package e2e is the end-to-end suite (TDD-08 §9, §10): each acceptance case T-n of SDD §15 as a
// test TestT<n>…, over HTTP against the built image and the real stack of deploy/compose, with the
// additions in stack/. "make e2e" runs it, and CI does on every pull request and release tag.
//
// Its files have the build tag e2e, which keeps them out of "go test ./...". TestTraceability has no
// tag: it fails there when a case has no test.
//
// AUTH1_E2E_PROJECT names the compose project, by default one of the run's own. With it set,
// AUTH1_E2E_KEEP=1 keeps the stack, and the next run under the same name uses it again.
// AUTH1_E2E_LOGS is the directory the containers' logs are saved in when a run fails. An image named by
// AUTH1_IMAGE or NOTIFICATION_IMAGE is tested as it is, not built.
package e2e
