// Command load is the load test (TDD-08 §9) and the timing of the password hash (TDD-03 §1.3). README.md
// has the method and the commands; "make load", "make load-hash" and "make load-smoke" run it.
//
//   - run starts deploy/compose with the additions in stack/ under a project name of its own, several
//     auth1 replicas with the limits of deploy/k8s, seeds accounts and sessions, runs the k6 scripts of
//     k6/ against them, a discarded warm-up first, watches auth1's containers and metrics meanwhile, and
//     removes the stack again. It writes the results to a directory and fails when a run was not right.
//   - hash times single hashes, by memory, iterations and hashes at once, in a container with a pod's
//     limits. hash-point is the part of it that runs in there.
//
// The accounts, tokens and keys are test data of a stack that is removed.
package main
