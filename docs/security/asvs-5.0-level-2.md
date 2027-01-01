# OWASP ASVS 5.0.0, Level 2

Every requirement of Levels 1 and 2 of the
[OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release),
judged against auth1. [README.md](README.md) says what the statuses mean, how it was done, and has the counts.

An id is cited in full as `v5.0.0-<id>`, for example `v5.0.0-1.1.1`. The requirements are described here in
a few words of our own: read the standard for what each one asks. The standard is by the OWASP Foundation, under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); none of its text is copied.

**Met** names what was opened and read: a file, a test, or an acceptance case `T-n` of
[SDD](../design.md) §15, each of which has its test in [test/e2e](../../test/e2e/doc.go).

## V1 Encoding and sanitisation

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 1.1.1 | 2 | Input is decoded once, before it is checked | Met | JSON is decoded by the generated binder and an identifier is normalised once: normalising a normalised value changes nothing. [`FuzzEmail`](../../internal/domain/identifier/email_test.go) |
| 1.1.2 | 2 | Output is encoded last, by its interpreter | Met | Bodies are written by `encoding/json`, HTML mail by `html/template`. [`TestRenderHTMLEscapes`](../../internal/adapters/delivery/direct/templates_test.go) |
| 1.2.1 | 1 | Output is encoded for its context | Met | JSON answers with a fixed media type; HTML exists only in mail. [`TestRenderHTMLEscapes`](../../internal/adapters/delivery/direct/templates_test.go), [`TestRenderSubjectNewline`](../../internal/adapters/delivery/direct/templates_test.go) |
| 1.2.2 | 1 | Built URLs are safe | Met | A link is the client's configured `link_base_url` and a base64url token; nothing in it comes from a request. [`TestResolverLinks`](../../internal/app/resolver_test.go) |
| 1.2.3 | 1 | No JavaScript or JSON injection | Met | No JavaScript is built, and JSON only by its encoder. [`TestNonDomainError`](../../internal/http/problem/problem_test.go) |
| 1.2.4 | 1 | Queries take parameters | Met | Values go through bun's placeholders. What is built with `Sprintf` takes only constant names and counters: the statements of [`operator_reencrypt.go`](../../internal/adapters/postgres/operator_reencrypt.go) and the savepoints of [`uow.go`](../../internal/adapters/postgres/uow.go) |
| 1.2.5 | 1 | No operating-system command injection | Not applicable | The binary starts no process: `os/exec` is not imported. |
| 1.2.6 | 2 | No LDAP injection | Not applicable | No LDAP. |
| 1.2.7 | 2 | No XPath injection | Not applicable | No XML. |
| 1.2.8 | 2 | No LaTeX injection | Not applicable | No LaTeX. |
| 1.2.9 | 2 | Input in regular expressions is escaped | Not applicable | Every pattern is a constant; Go's engine also runs in linear time. |
| 1.3.1 | 1 | HTML from an editor is sanitised | Not applicable | No HTML is accepted. |
| 1.3.2 | 1 | No dynamic code execution | Not applicable | Go has no `eval`, and no expression language is used. |
| 1.3.3 | 2 | Data for a dangerous context is cleaned first | Met | Mail headers, the actor header and the XFCC header are checked for form and length. [`TestMailHeaderInjection`](../../internal/adapters/delivery/direct/mail_test.go), [`TestWorkloadIdentity`](../../internal/http/middleware/caller/identity_test.go) |
| 1.3.4 | 2 | SVG content is sanitised | Not applicable | No SVG is accepted. |
| 1.3.5 | 2 | Markup and style content is sanitised | Not applicable | None is accepted. |
| 1.3.6 | 2 | No server-side request forgery | Met | Every address auth1 calls is configuration, and a redirect is not followed. [`TestHTTPClient`](../../internal/adapters/clientkeys/store_test.go), [`TestSMSStatuses`](../../internal/adapters/delivery/direct/sms_test.go) |
| 1.3.7 | 2 | No template is built from input | Met | Templates are files read at start-up; values are only data for them. [`TestLoadRefuses`](../../internal/adapters/delivery/direct/templates_test.go), [`TestRenderHTMLEscapes`](../../internal/adapters/delivery/direct/templates_test.go) |
| 1.3.8 | 2 | No JNDI injection | Not applicable | No Java. |
| 1.3.9 | 2 | No memcache injection | Not applicable | No memcache. Redis is called with arguments, never with a built command. |
| 1.3.10 | 2 | No format string from input | Met | `go vet` refuses a call whose only argument is a format that is not constant, in `make lint` and in CI. [`Makefile`](../../Makefile), [`ci.yml`](../../.github/workflows/ci.yml) |
| 1.3.11 | 2 | No mail injection | Met | A line break in an address or a subject is refused. [`TestMailHeaderInjection`](../../internal/adapters/delivery/direct/mail_test.go), [`TestRenderSubjectNewline`](../../internal/adapters/delivery/direct/templates_test.go) |
| 1.4.1 | 2 | Memory-safe strings and pointers | Met | Go, without `unsafe` or cgo in the image. [`Dockerfile`](../../Dockerfile) |
| 1.4.2 | 2 | No integer overflow | Met | gosec checks conversions in `golangci-lint`; limits are checked at the edge. [`.golangci.yml`](../../.golangci.yml), [`TestDirectoryBodyChecks`](../../internal/http/handlers/directory_test.go) |
| 1.4.3 | 2 | Memory and resources are released | Met | Go frees memory; servers, pools and requests have time limits. [`TestNewServerTimeouts`](../../internal/http/server/router_test.go), [`TestPoolExhausted`](../../cmd/auth1/overload_test.go) |
| 1.5.1 | 1 | XML parsers are restricted | Not applicable | No XML is parsed. |
| 1.5.2 | 2 | Safe deserialisation | Met | JSON into fixed Go types only; tokens and assertions with typed claims. [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |

## V2 Validation and business logic

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 2.1.1 | 1 | Input rules are documented | Met | The contract gives each field's form ([`openapi.yaml`](../../api/openapi.yaml)), TDD-01 §2 the identifiers' ([TDD-01](../../docs/tdd/TDD-01-identity-and-data.md)). |
| 2.1.2 | 2 | Rules for combined input are documented | Met | Required identifier types, one second factor of two, a status with its reason and end date: [`openapi.yaml`](../../api/openapi.yaml), [TDD-05](../../docs/tdd/TDD-05-service-access.md). |
| 2.1.3 | 2 | Business limits are documented | Met | L-1…L-15 with their defaults and scope: [TDD-07](../../docs/tdd/TDD-07-abuse-protection.md). |
| 2.2.1 | 1 | Input is validated | Met | Identifiers, passwords, locales, roles, clients and shapes are checked. The length of a registration's display name was not, and is since [#145](https://github.com/arafat-hasan/auth1/issues/145). A secret is not checked for length: it is hashed and compared, and the 64 KiB body limit bounds it. [`TestStartRegistrationErrors`](../../internal/app/registration_test.go), [`TestStartRegistrationDisplayName`](../../internal/http/handlers/registration_test.go), [`TestAccountControlShape`](../../internal/http/handlers/accountcontrol_test.go), [`TestDirectoryBodyChecks`](../../internal/http/handlers/directory_test.go), [`TestBodyLimitOverTheWire`](../../internal/http/middleware/bodylimit_test.go) |
| 2.2.2 | 1 | Validation happens on the server | Met | auth1 is the server, and trusts no client's check. [`TestStartRegistrationErrors`](../../internal/app/registration_test.go) |
| 2.2.3 | 2 | Combined input is checked | Met | [`TestStartRegistrationErrors`](../../internal/app/registration_test.go), [`TestDirectoryBodyChecks`](../../internal/http/handlers/directory_test.go) |
| 2.3.1 | 1 | Steps run in order and none is skipped | Met | A flow has a step, checked under its lock. T-1, T-31, [`TestAcceptMisses`](../../internal/app/invitations_accept_pg_test.go), [`TestCompleteRefusesWithoutMFA`](../../internal/app/signin_test.go) |
| 2.3.2 | 2 | Business limits are enforced | Met | [`TestLimitsThroughAPI`](../../cmd/auth1/limits_test.go), T-2, T-20 |
| 2.3.3 | 2 | An operation succeeds whole or not at all | Met | One transaction holds the change, its event, its message and its audit. [`TestNoChangeWithoutAudit`](../../internal/ops/audit_pg_test.go), T-26 |
| 2.3.4 | 2 | Limited things are not taken twice | Met | [`TestRecordConcurrent`](../../internal/adapters/postgres/clientassertions_test.go), [`TestSMSBudgetConcurrent`](../../internal/adapters/postgres/smsbudget_test.go), [`TestSendCountsConcurrent`](../../internal/adapters/postgres/flows_limits_test.go), [`TestI3ConcurrentRotation`](../../internal/adapters/postgres/sessions_rotate_test.go) |
| 2.4.1 | 2 | Automation is limited | Met | Per IP, account, address and client, and a limit on hashes at once. The bot-defence port allows everything until a product fills it (O-8). [`TestLimitsThroughAPI`](../../cmd/auth1/limits_test.go), T-36 |

## V3 Web front end

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 3.2.1 | 1 | A browser does not render an API answer | Met | `nosniff` and a policy that loads and embeds nothing on every answer, since [#144](https://github.com/arafat-hasan/auth1/issues/144). [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 3.2.2 | 1 | Text is rendered as text | Not applicable | auth1 has no pages. The relying product's pages show its data. |
| 3.3.1 | 1 | Cookies are `Secure`, with a prefix | Met | [`TestRefreshAPICookie`](../../cmd/auth1/refresh_test.go) |
| 3.3.2 | 2 | Each cookie has the right `SameSite` | Met | Both are `Strict`. [`TestRefreshAPICookie`](../../cmd/auth1/refresh_test.go) |
| 3.3.3 | 2 | Cookies have the `__Host-` prefix | Not met | The device cookie has it. The refresh cookie is `__Secure-` with the path of the session operations, because `__Host-` demands `Path=/` (TDD-04 §4.1). [#153](https://github.com/arafat-hasan/auth1/issues/153). Accepted: see [README.md](README.md#accepted-risks) |
| 3.3.4 | 2 | A session cookie is `HttpOnly`, and its value sent no other way | Met | A cookie client never gets the refresh token in a body. [`TestRefreshAPICookie`](../../cmd/auth1/refresh_test.go), [`TestRefreshAPIBothTokens`](../../cmd/auth1/refresh_test.go) |
| 3.4.1 | 1 | HSTS on every answer | Duty | The proxy ends TLS, and the policy covers its whole host: [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §8 asks for a year at least, with subdomains where the product can. |
| 3.4.2 | 1 | CORS allows known origins only | Met | [`TestCORSExactEcho`](../../internal/http/middleware/browser/browser_test.go), [`TestCORSDisallowedNoHeaders`](../../internal/http/middleware/browser/browser_test.go) |
| 3.4.3 | 2 | A content security policy | Met | Since [#144](https://github.com/arafat-hasan/auth1/issues/144). [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 3.4.4 | 2 | `nosniff` on every answer | Met | Since [#144](https://github.com/arafat-hasan/auth1/issues/144). [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 3.4.5 | 2 | A referrer policy | Met | Since [#144](https://github.com/arafat-hasan/auth1/issues/144). A link's token is in the fragment, which no browser sends. [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go), [`TestResolverLinks`](../../internal/app/resolver_test.go) |
| 3.4.6 | 2 | No framing | Met | Since [#144](https://github.com/arafat-hasan/auth1/issues/144). [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 3.5.1 | 1 | Cross-site requests are refused | Met | The `Origin` is checked against the client's own. [`TestGuardRefusesDisallowedOrigin`](../../internal/http/middleware/browser/browser_test.go), [`TestClientOriginAPI`](../../cmd/auth1/origin_test.go) |
| 3.5.2 | 1 | No sensitive call without a preflight | Met | A body that is not JSON is refused. [`TestGuardContentType`](../../internal/http/middleware/browser/browser_test.go) |
| 3.5.3 | 1 | Safe methods change nothing | Met | The `GET` operations only read: [`routes_gen.go`](../../internal/http/gen/routes_gen.go). [`TestGuardRefusesDisallowedOrigin`](../../internal/http/middleware/browser/browser_test.go) |
| 3.5.4 | 2 | Each application has its own host | Duty | The deployment chooses the hosts (A-2). The cookies are set for auth1's host alone. |
| 3.5.5 | 2 | `postMessage` checks its origin | Not applicable | No browser code. |
| 3.7.1 | 2 | No obsolete client technology | Not applicable | No browser code. |
| 3.7.2 | 2 | Redirects go to known hosts | Not applicable | auth1 never redirects. |

## V4 API and web service

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 4.1.1 | 1 | The right `Content-Type` | Met | `application/json` or `application/problem+json`, both UTF-8 by definition. The contract check holds each exchange of the acceptance suite. [`TestNonDomainError`](../../internal/http/problem/problem_test.go), [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 4.1.2 | 2 | Only pages redirect to HTTPS | Duty | auth1 redirects nothing. The proxy must refuse plain HTTP to the API: [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §8. |
| 4.1.3 | 2 | A user cannot set a proxy's headers | Met | Forwarded addresses and identities count only from configured peers. [`TestResolve`](../../internal/http/clientip/clientip_test.go), [`TestWorkloadIdentity`](../../internal/http/middleware/caller/identity_test.go), T-10 |
| 4.2.1 | 2 | Message lengths are read one way | Met | [`TestMessageFraming`](../../internal/http/server/framing_test.go). The proxy must do the same. |
| 4.3.1 | 2 | GraphQL queries are limited | Not applicable | No GraphQL. |
| 4.3.2 | 2 | GraphQL introspection is off | Not applicable | No GraphQL. |
| 4.4.1 | 1 | WebSockets use TLS | Not applicable | No WebSocket. |
| 4.4.2 | 2 | A WebSocket checks its origin | Not applicable | No WebSocket. |
| 4.4.3 | 2 | WebSocket tokens follow the session rules | Not applicable | No WebSocket. |
| 4.4.4 | 2 | WebSocket tokens come from the session | Not applicable | No WebSocket. |

## V5 File handling

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 5.1.1 | 2 | Allowed uploads are documented | Not applicable | auth1 takes and serves no files. |
| 5.2.1 | 1 | Upload size is limited | Not applicable | No uploads. The body limit covers JSON. |
| 5.2.2 | 1 | An upload's type is checked | Not applicable | No uploads. |
| 5.2.3 | 2 | Archives are checked before unpacking | Not applicable | No uploads. |
| 5.3.1 | 1 | Uploads are never executed | Not applicable | No uploads. |
| 5.3.2 | 1 | File paths do not come from users | Not applicable | No request names a file: every path is configuration. |
| 5.4.1 | 2 | Download names are set by the server | Not applicable | No downloads. |
| 5.4.2 | 2 | Download names are encoded | Not applicable | No downloads, and no attachments in mail. |
| 5.4.3 | 2 | Files are scanned for malware | Not applicable | No files. |

## V6 Authentication

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 6.1.1 | 1 | Defences against guessing are documented | Met | Limits, delays, their settings, and why no account locks: [TDD-07](../../docs/tdd/TDD-07-abuse-protection.md) §2–§4. |
| 6.1.2 | 2 | Words a password may not hold are documented | Duty | auth1 knows no product (D-1): [TDD-03](../../docs/tdd/TDD-03-credentials-and-mfa.md) §2 says which words the product must list, and where to keep them. |
| 6.1.3 | 2 | All ways to sign in are documented together | Met | SDD D-6, D-8 and §9 ([SDD](../../docs/design.md)), with the strength of each in `amr` ([TDD-03](../../docs/tdd/TDD-03-credentials-and-mfa.md) §7). |
| 6.2.1 | 1 | At least 8 characters | Met | The default is 12, and production refuses less than 8. [`TestLength`](../../internal/domain/password/password_test.go), [`TestValidateFloors`](../../internal/config/validate_test.go) |
| 6.2.2 | 1 | A password can be changed | Met | T-32, [`TestChangePasswordRevokesOthers`](../../internal/app/passwordchange_pg_test.go) |
| 6.2.3 | 1 | A change needs the current password | Met | T-32, [`TestReauthSameAnswer`](../../internal/app/reauth_pg_test.go) |
| 6.2.4 | 1 | The 3000 commonest passwords are refused | Duty | auth1 refuses what the deployment's file holds, and ships none. [TDD-03](../../docs/tdd/TDD-03-credentials-and-mfa.md) §2 asks for at least 3000 that the length policy allows; `serve` and `config check` warn of fewer, since [#149](https://github.com/arafat-hasan/auth1/issues/149). [`TestWarnDenyList`](../../cmd/auth1/config_test.go) |
| 6.2.5 | 1 | No rules of composition | Met | [`TestEveryReason`](../../internal/domain/password/denylist_test.go) |
| 6.2.6 | 1 | The password field masks its text | Duty | The relying product's page. |
| 6.2.7 | 1 | Pasting and password managers work | Duty | The relying product's page. |
| 6.2.8 | 1 | The password is checked as typed | Met | Nothing is cut or folded. Only Unicode normalisation (NFKC) is applied, as NIST SP 800-63B-4 advises. [`TestNFKC`](../../internal/adapters/crypto/argon2id/hasher_test.go), [`TestLength`](../../internal/domain/password/password_test.go) |
| 6.2.9 | 2 | 64 characters are allowed | Met | Production refuses a lower maximum. [`TestLength`](../../internal/domain/password/password_test.go), [`TestValidateFloors`](../../internal/config/validate_test.go) |
| 6.2.10 | 2 | Passwords do not expire | Met | There is no age limit in the configuration ([`config.example.yaml`](../../config.example.yaml)), and a sign-in never asks for a new password: [`signin.go`](../../internal/app/signin.go) |
| 6.2.11 | 2 | The documented words are refused | Duty | As 6.1.2: auth1 refuses the words that the product puts in the file. |
| 6.2.12 | 2 | Breached passwords are refused | Duty | auth1 refuses those in the deployment's file, for which [TDD-03](../../docs/tdd/TDD-03-credentials-and-mfa.md) §2 asks; it calls no breach service. |
| 6.3.1 | 1 | Defences against guessing work | Met | T-16, T-34, [`TestLimitsThroughAPI`](../../cmd/auth1/limits_test.go) |
| 6.3.2 | 1 | No default accounts | Met | The first administrator is invited by an address in a mounted file, and chooses a password. [`TestBootstrapInvites`](../../internal/app/bootstrap_pg_test.go), T-21 |
| 6.3.3 | 2 | Two factors to sign in | Duty | Set by client: `mfa: required` is enforced (I-16), and optional elsewhere. SDD D-8 has the reason and what stands in for it. The product must set it where it needs Level 2. T-31, [`TestCompleteRefusesWithoutMFA`](../../internal/app/signin_test.go) |
| 6.3.4 | 2 | No undocumented way in, all equally strong | Met | Each way ends in one decision. T-7, T-30, T-31, [`TestCompleteRefusesWithoutMFA`](../../internal/app/signin_test.go) |
| 6.4.1 | 1 | First secrets are random and short-lived | Met | auth1 makes no first password: an invitation is a single-use link that expires. T-21, [`TestNewLinkTokenAndHandle`](../../internal/domain/flow/secret_test.go), [`TestAcceptMisses`](../../internal/app/invitations_accept_pg_test.go) |
| 6.4.2 | 1 | No password hints or secret questions | Met | The contract has none: [`openapi.yaml`](../../api/openapi.yaml). |
| 6.4.3 | 2 | A reset does not go round the second factor | Met | T-5, T-38 |
| 6.4.4 | 2 | A lost factor needs proof of identity | Duty | The product's support proves who asks (SDD D-8); auth1 resets on its scoped, audited call. T-33 |
| 6.5.1 | 2 | Each code works once | Met | [`TestVerifyConsumedNeverVerifies`](../../internal/domain/flow/verify_test.go), [`TestVerifyOTPOnce`](../../internal/app/signin_otp_verify_pg_test.go), T-31 |
| 6.5.2 | 2 | Short recovery codes are hashed like passwords | Not met | They have 50 bits and are kept as an HMAC-SHA-256 under a mounted key, not as a salted password hash. [#152](https://github.com/arafat-hasan/auth1/issues/152). Accepted: see [README.md](README.md#accepted-risks) |
| 6.5.3 | 2 | Codes and seeds come from a secure generator | Met | [`TestNewOTP`](../../internal/domain/flow/secret_test.go), [`TestNewSecret`](../../internal/domain/mfa/enrol_test.go), [`TestNewRecoveryCode`](../../internal/domain/mfa/enrol_test.go) |
| 6.5.4 | 2 | Codes have at least 20 bits | Met | Six uniform digits, which the requirement names as enough. [`TestOTPUniform`](../../internal/domain/flow/secret_test.go), [`TestValidateFloors`](../../internal/config/validate_test.go) |
| 6.5.5 | 2 | Codes live 10 minutes, a TOTP 30 seconds | Not met | A TOTP is accepted one step either side by default, so for up to 90 s, and a deployment may set two; an OTP lives 5 min by default, and at most 10; a reset link lives 30 min by default, and at most 2 h. [`TestMatchSkew`](../../internal/domain/mfa/totp_test.go). [#151](https://github.com/arafat-hasan/auth1/issues/151). Accepted: see [README.md](README.md#accepted-risks) |
| 6.6.1 | 2 | SMS codes only to a proven number, with an alternative and a warning | Duty | auth1 sends them only to a verified number and offers TOTP (T-4, T-30). The product must tell people of the risk. |
| 6.6.2 | 2 | A code belongs to the request it was made for | Met | [`TestVerifyOTPUniform`](../../internal/app/signin_otp_verify_pg_test.go), T-4 |
| 6.6.3 | 2 | Codes cannot be guessed | Met | Three tries a code, then a pause. T-22, [`TestVerifyAttemptSequence`](../../internal/domain/flow/verify_test.go) |
| 6.8.1 | 2 | Identities of several providers stay apart | Not applicable | No external identity provider. |
| 6.8.2 | 2 | A provider's assertions are verified | Not applicable | No external identity provider. For service clients' assertions see 9.1.1. |
| 6.8.3 | 2 | A SAML assertion works once | Not applicable | No SAML. |
| 6.8.4 | 2 | A provider's authentication strength is checked | Not applicable | No external identity provider. |

## V7 Session management

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 7.1.1 | 2 | Session lifetimes are documented and justified | Met | 7 days idle and 30 days in all. SDD D-12 says why they differ from NIST SP 800-63B-4, and what a deployment that needs AAL2 sets. [design.md](../design.md) |
| 7.1.2 | 2 | The number of sessions is documented | Met | No cap: SDD O-7 ([SDD](../../docs/design.md) §18). A person sees and ends them all. |
| 7.1.3 | 2 | Federated sessions are documented | Not applicable | No federation. |
| 7.2.1 | 1 | Sessions are verified by the server | Met | [`TestIntrospectRevoked`](../../cmd/auth1/introspection_test.go), T-14 |
| 7.2.2 | 1 | Session tokens are made per session | Met | T-14, [`TestCreateIdleCapped`](../../internal/adapters/postgres/sessions_test.go) |
| 7.2.3 | 1 | Reference tokens are random, 128 bits at least | Met | 256 bits. [`TestNewLinkTokenAndHandle`](../../internal/domain/flow/secret_test.go), [`signin_complete.go`](../../internal/app/signin_complete.go) |
| 7.2.4 | 1 | A new sign-in ends the old session | Met | The one whose refresh cookie the request carries, when it is the same account's on the same client, since [#154](https://github.com/arafat-hasan/auth1/issues/154). A native client signs out first. [`TestSignInReplacesSession`](../../internal/app/signin_replaced_pg_test.go), [`TestSignInReplacesSessionAPI`](../../cmd/auth1/signin_replaced_test.go) |
| 7.3.1 | 2 | Idle sessions end | Met | [`TestFindTokenLive`](../../internal/adapters/postgres/sessions_test.go), [`TestRotateIdleCapped`](../../internal/adapters/postgres/sessions_rotate_test.go) |
| 7.3.2 | 2 | Sessions end at a fixed age | Met | [`TestCreateIdleCapped`](../../internal/adapters/postgres/sessions_test.go), [`TestRotateIdleCapped`](../../internal/adapters/postgres/sessions_rotate_test.go) |
| 7.4.1 | 1 | An ended session is not accepted | Met | At once by auth1 and introspection. A service that checks tokens alone accepts one until it expires, 15 minutes at most (SDD D-12). [`TestIntrospectRevoked`](../../cmd/auth1/introspection_test.go), [`TestSignOutStopsRefresh`](../../cmd/auth1/me_test.go) |
| 7.4.2 | 1 | Disabling an account ends its sessions | Not met | Closing does. Suspending or banning leaves them, restricted to reading the state and signing out, unless the caller asks for `revoke_sessions` (SDD D-5). T-8, T-27. [#155](https://github.com/arafat-hasan/auth1/issues/155). Accepted: see [README.md](README.md#accepted-risks) |
| 7.4.3 | 2 | Other sessions can be ended after a change of factor | Met | A password change, reset and MFA removal end them; otherwise the person can at any time. [`TestChangePasswordRevokesOthers`](../../internal/app/passwordchange_pg_test.go), T-5, T-37, [`TestRevokeOthers`](../../internal/app/mysessions_pg_test.go) |
| 7.4.4 | 2 | Signing out is easy to find | Duty | The relying product's pages; auth1 has the operation. |
| 7.4.5 | 2 | Administrators can end sessions | Met | One account's by the service API, all by the operator command. [`TestAccountControlAPI`](../../cmd/auth1/accountcontrol_test.go), [`TestSessionsCmd`](../../cmd/auth1/operator_test.go) |
| 7.5.1 | 2 | Sensitive changes need the password again | Met | And the second factor, when there is one. T-32, T-6, [`TestReauthSameAnswer`](../../internal/app/reauth_pg_test.go) |
| 7.5.2 | 2 | People see and, after authenticating again, end sessions | Not met | They see and end them, but without authenticating again (SDD D-9). [`TestRevokeOne`](../../internal/app/mysessions_pg_test.go). [#156](https://github.com/arafat-hasan/auth1/issues/156). Accepted: see [README.md](README.md#accepted-risks) |
| 7.6.1 | 2 | Session lifetimes agree across a federation | Not applicable | No federation. |
| 7.6.2 | 2 | No session without the person's action | Not applicable | No federation. Every session follows a password or a code. |

## V8 Authorisation

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 8.1.1 | 1 | Rules for functions and data are documented | Met | Scopes, restricted sessions and ownership: [TDD-05](../../docs/tdd/TDD-05-service-access.md) §3 and `x-auth1-scope` in [`openapi.yaml`](../../api/openapi.yaml). |
| 8.1.2 | 2 | Rules for fields are documented | Met | Identifier values have a scope of their own: [TDD-05](../../docs/tdd/TDD-05-service-access.md) §5. |
| 8.2.1 | 1 | Functions need a permission | Met | [`TestEveryServiceOperationRequiresCaller`](../../internal/http/middleware/caller/api_test.go), T-10, T-28 |
| 8.2.2 | 1 | Data needs a permission | Met | Another account's session is as if it did not exist. [`TestRevokeOneNotFound`](../../internal/app/mysessions_pg_test.go) |
| 8.2.3 | 2 | Fields need a permission | Met | [`TestDirectoryValuesNeedScope`](../../internal/app/directory_test.go), T-11 |
| 8.3.1 | 1 | Permissions are checked by the server | Met | [`TestEveryServiceOperationRequiresCaller`](../../internal/http/middleware/caller/api_test.go), T-10 |
| 8.4.1 | 2 | Tenants are kept apart | Not applicable | One deployment serves one product: there are no tenants (SDD §3). |

## V9 Self-contained tokens

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 9.1.1 | 1 | A token's signature is verified first | Met | [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go), [`TestRefusals`](../../internal/app/clientcreds/clientcreds_test.go) |
| 9.1.2 | 1 | Only listed algorithms | Met | RS256 and ES256, and the key's own. [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go), [`TestLoadRefuses`](../../internal/adapters/keyring/file_test.go) |
| 9.1.3 | 1 | Keys come from trusted places | Met | A header that names a key's place is refused. [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go), [`TestHTTPClient`](../../internal/adapters/clientkeys/store_test.go) |
| 9.2.1 | 1 | Validity times are checked | Met | [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |
| 9.2.2 | 2 | A token of another kind is refused | Met | [`TestValidateRefusesServiceToken`](../../internal/app/tokens/service_test.go), [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |
| 9.2.3 | 2 | Only tokens for this audience | Met | [`TestForeignAudience`](../../cmd/auth1/me_test.go), [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |
| 9.2.4 | 2 | Each token names its audience | Met | One audience a client, and none may repeat. T-24, [`TestValidateRules`](../../internal/config/validate_test.go) |

## V10 OAuth and OpenID Connect

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 10.1.1 | 2 | Tokens go only where needed | Met | A browser's refresh token is only in its cookie. [`TestRefreshAPICookie`](../../cmd/auth1/refresh_test.go), T-9 |
| 10.1.2 | 2 | A client accepts only answers it asked for | Not applicable | No authorization-code flow. |
| 10.2.1 | 2 | The code flow is safe from request forgery | Not applicable | auth1 is no OAuth client. |
| 10.2.2 | 2 | No mix-up of authorization servers | Not applicable | auth1 is no OAuth client. |
| 10.3.1 | 2 | A resource server checks the audience | Met | [`TestForeignAudience`](../../cmd/auth1/me_test.go) |
| 10.3.2 | 2 | Decisions use the token's claims | Met | T-10, T-28, [`TestValidateRefusesServiceToken`](../../internal/app/tokens/service_test.go) |
| 10.3.3 | 2 | A person is known by a lasting id | Met | `sub` is the account's UUID, never given again. [`TestForeignAudience`](../../cmd/auth1/me_test.go), [TDD-04](../../docs/tdd/TDD-04-sessions-tokens-and-keys.md) §1 |
| 10.3.4 | 2 | Needed strength is checked | Met | A sensitive operation asks for the factors again and does not rely on `amr`. T-32 |
| 10.4.1 | 1 | Redirect addresses are compared exactly | Not applicable | No redirect flow. |
| 10.4.2 | 1 | An authorization code works once | Not applicable | No authorization codes. |
| 10.4.3 | 1 | An authorization code is short-lived | Not applicable | No authorization codes. |
| 10.4.4 | 1 | Only the needed grants | Met | `client_credentials` alone. [`TestForm`](../../internal/app/clientcreds/clientcreds_test.go) |
| 10.4.5 | 1 | A replayed refresh token is stopped | Met | Rotation, and reuse ends the session. T-14, [`TestRefreshReuseRevokes`](../../internal/app/refresh_grace_pg_test.go) |
| 10.4.6 | 2 | The code flow needs PKCE | Not applicable | No authorization codes. |
| 10.4.7 | 2 | Client registration is guarded | Not applicable | Clients are configuration. |
| 10.4.8 | 2 | Refresh tokens end at a fixed age | Met | [`TestCreateIdleCapped`](../../internal/adapters/postgres/sessions_test.go), [`TestRotateIdleCapped`](../../internal/adapters/postgres/sessions_rotate_test.go) |
| 10.4.9 | 2 | A person can revoke refresh tokens | Met | By ending the session. [`TestRevokeOne`](../../internal/app/mysessions_pg_test.go), [`TestSignOutStopsRefresh`](../../cmd/auth1/me_test.go) |
| 10.4.10 | 2 | Service clients authenticate | Met | By a signed assertion, used once. [`TestRefusals`](../../internal/app/clientcreds/clientcreds_test.go), [`TestRecordConcurrent`](../../internal/adapters/postgres/clientassertions_test.go) |
| 10.4.11 | 2 | A client gets only its scopes | Met | [`TestScope`](../../internal/app/clientcreds/clientcreds_test.go) |
| 10.5.1 | 2 | An ID token is not replayed | Not applicable | No OpenID Connect. |
| 10.5.2 | 2 | A person is known by `sub` | Not applicable | No OpenID Connect. |
| 10.5.3 | 2 | The issuer in the metadata is checked | Not applicable | No OpenID Connect. |
| 10.5.4 | 2 | An ID token is for this client | Not applicable | No OpenID Connect. |
| 10.5.5 | 2 | Back-channel logout is guarded | Not applicable | No OpenID Connect. |
| 10.6.1 | 2 | Only safe response modes | Not applicable | No OpenID Connect. |
| 10.6.2 | 2 | No forced logout | Not applicable | No OpenID Connect. |
| 10.7.1 | 2 | People consent to each request | Not applicable | First-party clients only (SDD D-6). |
| 10.7.2 | 2 | Consent is informed | Not applicable | First-party clients only. |
| 10.7.3 | 2 | Consent can be withdrawn | Not applicable | First-party clients only. |

## V11 Cryptography

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 11.1.1 | 2 | A policy for keys and their life | Met | [inventories.md](inventories.md) §1: the life of each key by NIST SP 800-57, who holds it, and where auth1 departs from the standard. Keeping to the periods is the deployment's |
| 11.1.2 | 2 | An inventory of cryptography | Met | [inventories.md](inventories.md) §1.2: every key with its algorithm, what it may protect and what not, and the certificates. [`TestInventories`](../../test/security/checklist_test.go) finds a key file that is missing |
| 11.2.1 | 2 | Proven implementations | Met | Go's standard library and `golang.org/x/crypto`: [`go.mod`](../../go.mod), [`field.go`](../../internal/adapters/crypto/field.go) |
| 11.2.2 | 2 | Keys and algorithms can be replaced | Met | Signing, field and pepper keys are in keyrings: tokens, encrypted values and password hashes name their key, and passwords are hashed again when settings change. Two keys have no id beside their values, so replacing them costs more: the blind-index key needs every replica stopped (`auth1 crypto rebuild-bidx`), and the MAC key new recovery codes for everybody (TDD-08 §4). [`TestNeedsRehash`](../../internal/adapters/crypto/argon2id/hasher_test.go), [`TestRebuildIndexes`](../../internal/ops/rebuild_test.go), T-15 |
| 11.2.3 | 2 | 128 bits of security | Met | P-256, or RSA of at least 3072 bits, for tokens and for clients, since [#150](https://github.com/arafat-hasan/auth1/issues/150). HMAC-SHA-1 in TOTP is under 6.5 and 11.4.1. [`TestLoadRefuses`](../../internal/adapters/keyring/file_test.go), [`TestParse`](../../internal/adapters/clientkeys/parse_test.go) |
| 11.3.1 | 1 | No weak modes or padding | Met | Encryption is AES-256-GCM alone. For signatures see 11.6.1. [`field.go`](../../internal/adapters/crypto/field.go), [`TestOpenTamperedEveryByte`](../../internal/adapters/crypto/field_test.go) |
| 11.3.2 | 1 | Approved ciphers only | Met | AES-256-GCM. [`field.go`](../../internal/adapters/crypto/field.go), [`TestSealNonceFresh`](../../internal/adapters/crypto/field_test.go) |
| 11.3.3 | 2 | Changed ciphertext is refused | Met | [`TestOpenTamperedEveryByte`](../../internal/adapters/crypto/field_test.go), [`TestOpenOtherPlace`](../../internal/adapters/crypto/field_test.go), T-35 |
| 11.4.1 | 1 | Approved hash functions only | Not met | SHA-256 everywhere but in TOTP, which uses HMAC-SHA-1 as RFC 6238 and the authenticator apps do. The standard's appendix C calls it legacy. [#157](https://github.com/arafat-hasan/auth1/issues/157). Accepted: see [README.md](README.md#accepted-risks) |
| 11.4.2 | 2 | Passwords have a slow hash | Met | Argon2id with 64 MiB and 2 passes, and a floor of 19 MiB and 2 passes, as appendix C asks. [`TestValidateFloors`](../../internal/config/validate_test.go), [`TestNeedsRehash`](../../internal/adapters/crypto/argon2id/hasher_test.go) |
| 11.4.3 | 2 | Signatures use a collision-resistant hash | Met | SHA-256. [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |
| 11.4.4 | 2 | Keys from passwords are stretched | Not applicable | No key comes from a password. |
| 11.5.1 | 2 | Secrets are random, 128 bits at least | Met | Handles, links and tokens have 256 bits. Codes people type are shorter: see 6.5.4. [`TestNewLinkTokenAndHandle`](../../internal/domain/flow/secret_test.go) |
| 11.6.1 | 2 | Approved signature algorithms only | Duty | The deployment, and each of its service clients, signs with ES256, the default since [#150](https://github.com/arafat-hasan/auth1/issues/150) (SDD D-12). RS256, which is RSASSA-PKCS1-v1_5 and which appendix C disallows, stays for a relying service that can verify nothing else. |

## V12 Secure communication

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 12.1.1 | 1 | TLS 1.2 or 1.3 only | Duty | The proxy or the mesh ends TLS. auth1's own calls ask for 1.2 at least. [`TestHTTPClient`](../../internal/adapters/clientkeys/store_test.go) |
| 12.1.2 | 2 | Strong cipher suites only | Duty | The proxy or the mesh. auth1's own calls use Go's defaults. |
| 12.1.3 | 2 | A client certificate is trusted before its name is used | Met | Today by the sidecar's word alone, from a configured peer: auth1 ends no TLS, so `peer_cert`, which reads only a verified chain, finds no identity. [`TestWorkloadIdentity`](../../internal/http/middleware/caller/identity_test.go) |
| 12.2.1 | 1 | TLS to every outside client | Duty | The proxy: [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §8. |
| 12.2.2 | 1 | Publicly trusted certificates outside | Duty | The proxy. |
| 12.3.1 | 2 | Every connection is encrypted | Met | PostgreSQL, the broker, mail, SMS and JWKS need TLS in production, and so do Redis and the trace collector since [#147](https://github.com/arafat-hasan/auth1/issues/147), unless the deployment states that a mesh encrypts them (`redis.tls`, `telemetry.otlp_tls`). The notification service may have an `http` address: it is called over the mesh, which also authenticates auth1 (TDD-06 §8.1). [`TestTLS`](../../internal/adapters/redis/tls_test.go), [`TestValidateRules`](../../internal/config/validate_test.go) |
| 12.3.2 | 2 | Certificates are verified | Met | Mail, SMS, the broker, JWKS, Redis and the trace collector verify them, and outside development so must a PostgreSQL DSN, since [#148](https://github.com/arafat-hasan/auth1/issues/148). With `verify-ca` the host's name is not checked: TDD-08 §3.1 keeps it for a CA of the database's own. [`TestOpenRefuses`](../../internal/adapters/postgres/pool_test.go), [`TestMailBadCertificate`](../../internal/adapters/delivery/direct/mail_test.go) |
| 12.3.3 | 2 | TLS between services | Duty | The mesh (SDD §6.1, A-5). A service without one uses client credentials over TLS. |
| 12.3.4 | 2 | Internal certificates come from trusted authorities | Duty | The deployment mounts its authority, in the DSN's `sslrootcert` or the system's store. |

## V13 Configuration

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 13.1.1 | 2 | Everything auth1 talks to is documented | Met | SDD §6.1 ([SDD](../../docs/design.md)) and the settings that name each ([TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §3). No user can name an address. |
| 13.2.1 | 2 | Back ends authenticate with short-lived credentials | Duty | Services do (T-10, [`TestRefusals`](../../internal/app/clientcreds/clientcreds_test.go)). For PostgreSQL, Redis, the broker and mail auth1 reads a mounted credential of its own account; the deployment chooses and rotates it. |
| 13.2.2 | 2 | Accounts have the least privileges | Met | [`TestAppGrants`](../../migrations/grants_test.go), [`TestAuditImmutable`](../../migrations/grants_test.go) |
| 13.2.3 | 2 | No default credentials | Duty | The roles are made without passwords ([`roles.sql`](../../deploy/postgres/roles.sql)); the deployment sets them. Those in `testdata` and `deploy/compose` are for development. |
| 13.2.4 | 2 | Outbound destinations are listed | Duty | auth1 calls only configured addresses; the deployment's network policy enforces it. |
| 13.2.5 | 2 | The server's destinations are listed | Duty | As 13.2.4. |
| 13.3.1 | 2 | Secrets live in a secrets manager | Duty | auth1 takes each secret from a mounted file and has none in its image; the deployment fills the files. [`TestDeployment`](../../test/deploy/manifests_test.go) |
| 13.3.2 | 2 | Secrets are open to few | Met | The service's pod has no migrator credential, and its files are readable by its group alone. [`TestPods`](../../test/deploy/manifests_test.go), [`deployment.yaml`](../../deploy/k8s/deployment.yaml) |
| 13.4.1 | 1 | No source control data is deployed | Met | The build takes an allow-list, and the image holds the binary. [`.dockerignore`](../../.dockerignore), [`Dockerfile`](../../Dockerfile) |
| 13.4.2 | 2 | No debug mode in production | Met | [`TestNewDeliveryRefusesCaptureOutsideDevelopment`](../../cmd/auth1/delivery_test.go), T-17 |
| 13.4.3 | 2 | No directory listings | Met | No files are served; an unknown path is `404`. [`TestRouter`](../../internal/http/server/router_test.go) |
| 13.4.4 | 2 | No `TRACE` | Met | [`TestTraceNotServed`](../../internal/http/server/framing_test.go) |
| 13.4.5 | 2 | Documentation and monitoring are not exposed | Met | No documentation is served, and metrics have a listener of their own. `/readyz` is on the API listener on purpose, for the platform: it names each dependency and whether it answers, and nothing else. [`run.go`](../../internal/http/server/run.go), [`TestRouter`](../../internal/http/server/router_test.go) |

## V14 Data protection

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 14.1.1 | 2 | Sensitive data is classified | Met | [inventories.md](inventories.md) §2: five levels, and the level of what each table and each other place holds. [`TestInventories`](../../test/security/checklist_test.go) finds a table that is missing |
| 14.1.2 | 2 | Each level has its rules | Met | [inventories.md](inventories.md) §2.1: for each level, encryption, protection against change, retention, logging and who may read it |
| 14.2.1 | 1 | Nothing sensitive in a URL | Met | Secrets are in bodies and headers, and a query on a form operation is refused. [`TestIntrospectRevoked`](../../cmd/auth1/introspection_test.go), [`TestResolverLinks`](../../internal/app/resolver_test.go), T-9 |
| 14.2.2 | 2 | Nothing sensitive in server caches | Met | `no-store` by default; Redis holds client addresses, service client ids and counts alone. [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go), T-9 |
| 14.2.3 | 2 | Nothing sensitive to third parties | Met | Messages leave as references. T-9, T-12 |
| 14.2.4 | 2 | The rules of each level are carried out | Met | [inventories.md](inventories.md) §2.3 has the tests that hold each rule. T-9, T-35, [`TestInvitationsAPI`](../../cmd/auth1/invitations_test.go), [`TestPurgeByAge`](../../internal/adapters/postgres/retention_test.go) |
| 14.3.1 | 1 | The browser forgets on sign-out | Duty | auth1 clears its cookie; the relying product clears its page and memory. |
| 14.3.2 | 2 | Browsers do not cache answers | Met | Every answer but the public keys and metadata is `no-store`, since [#144](https://github.com/arafat-hasan/auth1/issues/144). [`TestSecurityHeaders`](../../internal/http/server/securityheaders_test.go) |
| 14.3.3 | 2 | Nothing sensitive in browser storage | Duty | The relying product keeps the access token in memory (SDD D-12). |

## V15 Secure coding and architecture

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 15.1.1 | 1 | Time limits for fixing dependencies are documented | Met | 7 days for a critical, high or unrated vulnerability, 30 for the rest, and 30 for any other update: [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §10.1, since [#158](https://github.com/arafat-hasan/auth1/issues/158). |
| 15.1.2 | 2 | An inventory of third-party code | Met | [`go.mod`](../../go.mod) and its checksums, and base images pinned by digest ([`Dockerfile`](../../Dockerfile)). Each release has a bill of materials (SPDX) for each platform, attested to the image: [`release.yml`](../../.github/workflows/release.yml), [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §10.2. |
| 15.1.3 | 2 | Costly functions are documented | Met | Argon2id, its slots, and what happens when they are full: [TDD-07](../../docs/tdd/TDD-07-abuse-protection.md) §7 and [TDD-03](../../docs/tdd/TDD-03-credentials-and-mfa.md) §1.3. |
| 15.2.1 | 1 | Dependencies are within their time limits | Met | `govulncheck` found nothing on 2027-01-01, and runs every day: [`vulnerabilities.yml`](../../.github/workflows/vulnerabilities.yml). [`dependabot.yml`](../../.github/dependabot.yml) proposes updates each week, for every place that [`TestDependabotCovers`](../../test/security/dependencies_test.go) finds. |
| 15.2.2 | 2 | Costly functions cannot exhaust the service | Met | T-36, [`TestPoolExhausted`](../../cmd/auth1/overload_test.go) |
| 15.2.3 | 2 | No test or sample code in production | Met | The image holds the binary, and `/dev` exists only in development. [`Dockerfile`](../../Dockerfile), T-17 |
| 15.3.1 | 1 | Only the needed fields are returned | Met | [`TestDirectoryRecordMapping`](../../internal/http/handlers/directory_test.go), T-11 |
| 15.3.2 | 2 | Redirects are not followed | Met | [`TestHTTPClient`](../../internal/adapters/clientkeys/store_test.go), [`TestSMSStatuses`](../../internal/adapters/delivery/direct/sms_test.go) |
| 15.3.3 | 2 | No mass assignment | Met | A handler copies the named fields into a command. [`registration.go`](../../internal/http/handlers/registration.go), [`me.go`](../../internal/http/handlers/me.go) |
| 15.3.4 | 2 | The client's address is the real one | Met | [`TestResolve`](../../internal/http/clientip/clientip_test.go), [`TestRouterClientIP`](../../internal/http/server/router_test.go) |
| 15.3.5 | 2 | Types are strict | Met | Go's types, and typed claims. [`TestValidateRefusals`](../../internal/app/tokens/validate_test.go) |
| 15.3.6 | 2 | No prototype pollution | Not applicable | No JavaScript. |
| 15.3.7 | 2 | No parameter pollution | Met | A repeated credential or key is refused, and so is a query on a form operation. [`TestIntrospectRevoked`](../../cmd/auth1/introspection_test.go), [`TestRefreshAPIBothTokens`](../../cmd/auth1/refresh_test.go) |

## V16 Security logging and error handling

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 16.1.1 | 2 | An inventory of logs | Met | [inventories.md](inventories.md) §3: what each layer logs, in what form, where it is kept, for how long, and who reads it |
| 16.2.1 | 2 | Entries say when, where, who and what | Met | [`TestAccessLog`](../../internal/http/middleware/accesslog_test.go), [`TestAuditWrite`](../../internal/adapters/postgres/audit_test.go), [`TestSignInStepAudit`](../../internal/app/signin_test.go) |
| 16.2.2 | 2 | Clocks agree, in UTC | Duty | Times are UTC ([`TestClockNow`](../../internal/adapters/system/clock_test.go)). The deployment keeps the clocks in step (A-4). |
| 16.2.3 | 2 | Logs go only where documented | Met | Standard output and `auth_audit`: [`telemetry.go`](../../internal/telemetry/telemetry.go), [TDD-08](../../docs/tdd/TDD-08-operations-and-quality.md) §5.1 |
| 16.2.4 | 2 | Logs can be read together | Met | JSON, with a request and a trace id. [`TestHandlerFields`](../../internal/telemetry/log_test.go) |
| 16.2.5 | 2 | Sensitive data is not logged | Met | [`TestRedaction`](../../internal/telemetry/redact_test.go), [`TestBearerLogs`](../../internal/http/middleware/bearer/bearer_test.go), T-9 |
| 16.3.1 | 2 | Every authentication is logged | Met | With its factors, and why it failed. [`TestSignInStepAudit`](../../internal/app/signin_test.go), [`TestSignInSecondFactorAudit`](../../internal/app/signin_mfa_pg_test.go) |
| 16.3.2 | 2 | Refused access is logged | Met | [`TestDenialAuditedAndCounted`](../../internal/http/middleware/caller/middleware_test.go), [`TestBearerLogs`](../../internal/http/middleware/bearer/bearer_test.go) |
| 16.3.3 | 2 | Security events are logged | Met | Refusals are audited with their code. One by a per-IP limit is in the access log and a metric, not the audit. [`TestSignInStepAudit`](../../internal/app/signin_test.go), [`TestAccessLog`](../../internal/http/middleware/accesslog_test.go), [`TestServeRateLimitsAndFailsOpen`](../../cmd/auth1/serve_test.go) |
| 16.3.4 | 2 | Unexpected errors are logged | Met | [`TestNonDomainError`](../../internal/http/problem/problem_test.go), [`TestRecover`](../../internal/http/middleware/recover_test.go). An invalid keyring raises an alert too: [`TestWatchedKeyringInvalidGauge`](../../internal/adapters/crypto/watch_gauge_test.go) |
| 16.4.1 | 2 | No log injection | Met | Entries are encoded as JSON, and the route's pattern is logged, never the path. [`TestHandlerFields`](../../internal/telemetry/log_test.go), [`TestAccessLog`](../../internal/http/middleware/accesslog_test.go) |
| 16.4.2 | 2 | Logs cannot be read or changed by others | Duty | The audit is append-only for auth1's own role ([`TestAuditImmutable`](../../migrations/grants_test.go)). The deployment guards the log store. |
| 16.4.3 | 2 | Logs are sent to another system | Duty | The deployment collects standard output. |
| 16.5.1 | 2 | Errors tell nothing internal | Met | [`TestNonDomainError`](../../internal/http/problem/problem_test.go), [`TestRecover`](../../internal/http/middleware/recover_test.go) |
| 16.5.2 | 2 | A failed dependency does not break security | Met | Without Redis the per-IP limits stop, and the limits in PostgreSQL remain. T-16, [`TestServeRateLimitsAndFailsOpen`](../../cmd/auth1/serve_test.go) |
| 16.5.3 | 2 | Errors do not let a request through | Met | A failed audit or store refuses. The per-IP limits alone fail open, by decision (SDD D-17). [`TestDirectoryAuditFailClosed`](../../internal/app/directory_test.go), [`TestPanicKeepsServing`](../../internal/http/server/router_test.go), [`TestNoChangeWithoutAudit`](../../internal/ops/audit_pg_test.go) |

## V17 WebRTC

| Id | Level | Requirement | Status | Evidence or reason |
|---|---|---|---|---|
| 17.1.1 | 2 | TURN refuses internal addresses | Not applicable | No WebRTC. |
| 17.2.1 | 2 | DTLS keys are managed | Not applicable | No WebRTC. |
| 17.2.2 | 2 | DTLS suites are strong | Not applicable | No WebRTC. |
| 17.2.3 | 2 | SRTP is authenticated | Not applicable | No WebRTC. |
| 17.2.4 | 2 | Bad SRTP packets do no harm | Not applicable | No WebRTC. |
| 17.3.1 | 2 | Signalling survives a flood | Not applicable | No WebRTC. |
| 17.3.2 | 2 | Bad signalling does no harm | Not applicable | No WebRTC. |
