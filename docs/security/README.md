# Security verification

What was checked before 1.0, what was found, and how to do it again (TDD-08 §9).

| Document | What it is |
|---|---|
| [asvs-5.0-level-2.md](asvs-5.0-level-2.md) | Every requirement of Levels 1 and 2 of OWASP ASVS 5.0.0, judged against auth1 |
| [threat-model-review.md](threat-model-review.md) | Every threat of SDD §12: its mitigation in the code and the tests that hold it |
| [inventories.md](inventories.md) | The keys and how long each may live, the protection levels of the data, and the logs |
| [test/zap](../../test/zap/doc.go) | The ZAP scan of the running stack, run by `make zap` and in CI |
| [test/security](../../test/security/doc.go) | The test of the form of these documents |

Reviewed in December 2026 at WP-92, by reading code and tests. The review was made by the project itself:
it is no independent audit and no penetration test.

Looked at again on 2027-01-01 before 1.0.0, for the changes of WP-93 alone: the release workflow is a new trust
boundary. That gave a threat in SDD §12 with its row in the review, and new evidence for requirement 15.1.2. No key,
no data and no wire shape is new. ASVS 5.0.0 and the ZAP image were still the newest. The scan passed, and its two
informational alerts show no weakness: operations that take a password look like sign-in to ZAP, and the list of
accounts differs between its requests, which change the accounts; auth1 uses the user agent for the audit log alone.

## The checklist

| Status | Level 1 | Level 2 | Both |
|---|---|---|---|
| Met | 47 | 104 | 151 |
| Not met | 2 | 4 | 6 |
| Not applicable | 13 | 53 | 66 |
| Duty | 8 | 22 | 30 |

- **Met**: the row names a file, a test or an acceptance case that was opened and read. A design document
  alone is not evidence, except for a requirement that asks for a document.
- **Not met**: the row says what is missing and names its issue.
- **Not applicable**: auth1 has nothing the requirement is about; the row says why.
- **Duty**: the deployment (proxy, mesh, database, logs) or the relying product must meet it; the row says
  which.

## Findings

A finding is rated by its likelihood, as the design stands and with the deployment that TDD-08 §8 describes,
and its impact:

| | Low impact | Medium impact | High impact |
|---|---|---|---|
| **No attack known** | Low | Low | Low |
| **Low likelihood** | Low | Low | Medium |
| **Medium likelihood** | Low | Medium | High |
| **High likelihood** | Medium | High | High |

| Issue | Finding | Rating | State |
|---|---|---|---|
| [#144](https://github.com/arafat-hasan/auth1/issues/144) | No security headers on auth1's answers | Low | Fixed |
| [#145](https://github.com/arafat-hasan/auth1/issues/145) | A registration's display name has no length check | Low | Fixed |
| [#146](https://github.com/arafat-hasan/auth1/issues/146) | A NUL in a request loses its audit entry | Low | Fixed |
| [#148](https://github.com/arafat-hasan/auth1/issues/148) | `sslmode=require` is accepted in production | Medium | Fixed |
| [#149](https://github.com/arafat-hasan/auth1/issues/149) | An empty or short password deny-list is accepted without a word | Medium | Fixed: warned of |
| [#158](https://github.com/arafat-hasan/auth1/issues/158) | No time limits for updating vulnerable dependencies | Medium | Fixed |
| [#147](https://github.com/arafat-hasan/auth1/issues/147) | Redis cannot use TLS, and traces may go over http | Low | Fixed |
| [#150](https://github.com/arafat-hasan/auth1/issues/150) | The default signing algorithm is RS256, with 2048-bit keys allowed | Low | Fixed: RS256 is still allowed |
| [#154](https://github.com/arafat-hasan/auth1/issues/154) | Signing in does not end the session whose cookie it replaces | Low | Fixed |
| [#156](https://github.com/arafat-hasan/auth1/issues/156) | Ending other sessions does not ask for a factor again | Low | Accepted |
| [#159](https://github.com/arafat-hasan/auth1/issues/159) | Security documents are missing or scattered | Low | Fixed |
| [#151](https://github.com/arafat-hasan/auth1/issues/151) | TOTP codes and links live longer than the standard's limits | Low | Accepted; `otp.ttl` has a ceiling |
| [#152](https://github.com/arafat-hasan/auth1/issues/152) | Recovery codes are kept as a keyed HMAC | Low | Accepted |
| [#153](https://github.com/arafat-hasan/auth1/issues/153) | The refresh cookie has the `__Secure-` prefix | Low | Accepted |
| [#155](https://github.com/arafat-hasan/auth1/issues/155) | Suspending an account leaves its sessions, restricted | Low | Accepted |
| [#157](https://github.com/arafat-hasan/auth1/issues/157) | TOTP uses HMAC-SHA-1 | Low | Accepted |

### Accepted risks

An accepted risk is the owner's decision. The owner accepted these on 2027-01-01. Their requirements stay
**Not met** in the checklist, and each review asks whether the reason still holds.

| Issue | What is accepted | Why |
|---|---|---|
| [#151](https://github.com/arafat-hasan/auth1/issues/151) | A TOTP code is taken one step either side (`mfa.totp.skew_steps: 1`, the default), and a reset link lives 30 minutes (`links.reset_ttl`, the default). auth1 also allows two steps and up to 2 hours: a deployment that sets them is outside this acceptance | Clocks differ (RFC 6238 §5.2), and mail can be slow. A code works once and tries are limited |
| [#152](https://github.com/arafat-hasan/auth1/issues/152) | Recovery codes are kept as HMAC-SHA-256 | Without the key, which is not in the database, a code cannot be tested at all |
| [#153](https://github.com/arafat-hasan/auth1/issues/153) | The refresh cookie has the `__Secure-` prefix, not `__Host-` | Its narrow path keeps it out of every other request |
| [#155](https://github.com/arafat-hasan/auth1/issues/155) | Suspending or banning an account leaves its sessions, restricted | The client can tell the person what happened (SDD D-5) |
| [#156](https://github.com/arafat-hasan/auth1/issues/156) | Ending one's sessions takes the access token alone | A thief who has the token gains little by signing the owner out, who signs in again. Asking for the password would slow a person who is throwing an intruder out (SDD D-9) |
| [#157](https://github.com/arafat-hasan/auth1/issues/157) | TOTP uses HMAC-SHA-1 | Every authenticator app has it, and no attack on it is known. Until passkeys (SDD O-5) |

Any other finding is accepted by nobody until the owner says so and it stands here.

## The scan

`make zap` starts auth1 with [its own configuration](../../test/zap/config.yaml), whose limits (per
IP, per account and per code) and lifetimes are out of the way, gives ZAP the contract with live ids, handles and tokens as examples, and attacks every operation
signed in, but for sign-out, whose first success ends the session it is sent with. It fails when

- an operation did not succeed once with ZAP's request, or fewer than ten requests of the scan reached it past
  the limits and the credential checks. rules.yaml names the operations excused from the second, with the reason;
- ZAP raised an alert of Low risk or above that [rules.yaml](../../test/zap/rules.yaml) does not ignore, with
  its reason, or that file ignores what no longer happens;
- auth1 logged an error or stopped, or its log has a line that is no log record, such as a panic's;
- one of ZAP's active rules did not complete, or ZAP logged an error.

It is an active scan with generic attacks. It knows nothing of auth1's rules, such as who may do what to whom:
the tests hold those. `ZAP_REPORT_DIR=<directory> make zap` keeps ZAP's report and both logs.

## Doing it again

Before each release that changes a trust boundary, a credential or a contract, and at least once a year:

1. Look for a newer release of the standard. For one, take its list of ids and levels, replace
   `test/security/asvs-5.0.0.txt`, and judge what is new or changed.
2. Go through the checklist. Open what each **Met** row names and ask whether it still shows the requirement;
   ask whether each **Not applicable** is still so. Update the rows of the issues closed since.
3. Go through SDD §12: a new threat needs its row, with the code and a test that fails without it.
4. Take the current ZAP image, by digest, in [compose.yaml](../../test/zap/compose.yaml), run `make zap`, and read the informational
   alerts of the report too, which do not fail it.
5. File each finding with its rating. The repository is public: a high finding that can be exploited goes to
   the owner first, not into an issue.
6. Read [inventories.md](inventories.md) against the configuration, the schema and what the deployment does:
   ask whether each key is within its period, and who can read the logs.
7. Correct the counts, the findings and the date here. `go test ./test/security` checks the form.
