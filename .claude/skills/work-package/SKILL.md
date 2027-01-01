---
name: work-package
description: Takes one auth1 work package (a WP-NN issue) from its outline to a pull request.
argument-hint: <issue number>
disable-model-invocation: true
---

# Work package $ARGUMENTS

`docs/plan/README.md` has the conventions of the plan; this is the order of the steps.

1. **Read.** `gh issue view <n> --comments`, the TDD sections it refers to, and the global constraints G-1 … G-9 and
   Go practices of `gh issue view 69`. Check that the issues it depends on are closed; if one is open, stop and say so.
   Read the rule file of each area it touches (the index in `CLAUDE.md`).
2. **Check the design.** If the work contradicts the SDD, a TDD or a contract, stop: the design document changes first,
   in a pull request of its own.
3. **Branch** from an up-to-date `origin/master`: `wp-NN-<slug>`, the name the issue gives.
4. **Plan.** Write `## Steps` in the shape of #30: goal, architecture, spec, global constraints, review focus, then
   tasks, each with its files and its tests before its code. Show it to the user, and add it to the issue only when they
   agree: `gh issue edit` replaces the whole body, so keep what is there.
5. **Build, task by task.** Write the test, see it fail for the reason expected, write the code, see it pass, commit.
   Every invariant I-n the work implements has a test that fails when its enforcement is removed (G-7).
6. **Record.** What the code and the TDD do not show goes in the area's file in `.claude/rules`, never in `CLAUDE.md`.
   Go through the table "When you add something" in `CLAUDE.md`.
7. **Check.** `make generate` leaves no change; `make lint`, `make test` and `make vuln` pass; `make spec-lint` if a
   contract changed, and `make e2e` if behaviour seen from outside did. Report a check that was not run as not run.
8. **Pull request.** One, saying `Closes #<n>`, with what was done, how it was checked, and each *done when* box that is
   not met. Ask before pushing. Never merge it.
