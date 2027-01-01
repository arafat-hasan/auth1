---
paths:
  - "internal/adapters/delivery/**"
  - "internal/domain/message/**"
  - "internal/app/{delivery,deliveryrequest,notices,resolver}*.go"
  - "internal/adapters/postgres/references*.go"
  - "internal/testing/smtptest/**"
  - "internal/http/handlers/resolver*.go"
  - "cmd/auth1/{delivery,direct,notification,notices,resolver}*.go"
  - "testdata/example/templates/**"
---

# Delivery, resolver and delivery adapters

## Delivery (TDD-06 §5–§9)

- `internal/domain/message` holds the purposes of TDD-06 §7 as constants (`message.SignInCode` …, each the
  default type without `auth.`) with their channel, secret and variables; `message.NewTypes` applies
  `delivery.types`, checked by `loadMessageTypes` in `cmd/auth1` after `Validate` (`internal/config` cannot
  import domain).
- Identifier types say their `Channel()`.
- In `internal/app`, `MessageDelivery.Send(ctx, DeliveryRow) DeliveryOutcome` (sent, dropped, retry, parked;
  the relay owns retries) and `DeliveryResolver` (TDD-06 §6) are the ports; `Messages` builds the requests
  (`ChallengeCode`, `ChallengeLink`, `InvitationLink`, `Notice`) with references only (`IdentifierRef`,
  `ChallengeTargetRef`, `SecretRef`, `LinkRef`) and exactly the purpose's variables, plain strings or
  integers, refusing anything else with `ErrMessageInvalid`; a link goes only by email; never build a
  `DeliveryRequest` by hand.
- `MessageDelivery` adapters always set a `DeliveryOutcome` result: the zero value is none.
- `Notices.Send` writes a notice in the caller's transaction and returns a `NoticeSkip` when it writes none.
- It chooses the recipient: an explicit `Notice.To` if current or retired less than `retired_address_window`
  ago (no fallback); otherwise the verified email or, only when the deployment has no email type, the first
  verified identifier by type name.
- With an email type, notices go only by email, but for the two that `Notices.SendEach` may send to every
  address (`Purpose.ToAll`, below).
- `internal/adapters/delivery/capture` keeps the last 1000 messages resolved and serves `GET
  /dev/messages?to=`; `newDelivery` builds it only in `development` and `serve` mounts it through
  `server.Options.Dev` at the root, outside the contract.
- `test/contract` checks stored delivery bodies against `DeliveryRequest` with `apitest.CheckSchema`.

## Resolver (TDD-06 §5, §6)

- `app.Resolver` (`NewResolver` refuses a missing store, audit or logger, or a `RetiredWindow` not above 0)
  applies the rules to the delivery row its request id names: a reference resolves only if the row carries
  it (its recipient or a string variable), and only while open; a notice (request id = row id) alone reaches
  an identifier retired within `delivery.retired_address_window`.
- A link is the flow's client's `link_base_url` + `/verify` (`verify_identifier`, `resume`,
  `email_change_old`/`_new`), `/reset` (`reset_link`) or `/invitation` (`invitation`) + `#token=`; any other
  purpose or client is omitted.
- `Resolve` is the in-process `app.DeliveryResolver` of the capture adapter (no type check, audit or count;
  a store failure is `ErrResolverUnavailable`); `Hook` serves `POST /v1/hooks/delivery/resolve`
  (`(*handlers.API).WithResolver`, mounted by `serve` beside `newDelivery`, built in
  `cmd/auth1/resolver.go`): a `type` other than the row's resolves nothing, the answer is
  `ok`/`partial`/`denied` (`auth1_resolver_requests_total{result}`, recorded by the handler, which also
  refuses references outside the contract with `422`), and each call is audited `delivery.resolve` with the
  request id and counts, never a value.
- The store is `postgres.DeliveryReferences` (`app.ResolverStore`): one statement per value, no lock, no
  write (I-15), times from `now()`; the row is found through the unique index `outbox_delivery_request` on
  `body->>'request_id'` (migration `000005`), so a request id names one delivery row.
- Tests: `internal/app/resolver_pg_test.go` (T-12, T-23 by snapshotting the tables) and
  `cmd/auth1/resolver_test.go` (`withResolverCallers`, `regServer.hook`, `sentOf` reads a captured message's
  outbox row).

## Direct adapter (TDD-06 §8.2)

- `internal/adapters/delivery/direct.Adapter` (`direct.New`, refusing a missing resolver, templates or
  logger) resolves `DeliveryRequest.References()` in one call (an error retries, an omitted reference
  drops), renders `Substitute`d variables and sends by the channel's `direct.Transport`; no transport, no
  template or a failed template parks.
- Every `Reason` is a fixed text (with a stage and status at most), never a resolved value or a server's
  reply.
- `LoadTemplates(fs, defaultLocale)` parses `<type>/<locale>/{subject.txt, body.txt, body.html | sms.txt}`
  once (`missingkey=error`, `html/template` for `body.html`; dot names skipped; a partial email set, an
  unknown file or a parse error refused); `Render` falls back to the default locale and refuses a subject
  that is not one line; `Rendered` prints without its text, and `Mail`, `SMS` and their options without the
  password, the token or the URL's path and query.
- `Mail` (`NewMail`) is SMTP with TLS 1.2+: port 465 implicit TLS, any other STARTTLS, required (nothing
  after EHLO otherwise); 4xx, network or TLS failures retry, 5xx parks, and a send its context ends (or the
  connection deadline taken from it) is a retry `smtp: timed out`; the `Message-ID` comes from the request
  id.
- `SMS` (`NewSMS`) POSTs `{to, text, sender}` with a bearer token and `Idempotency-Key: <request_id>`,
  follows no redirect; 2xx sent, 408/429/5xx retry, else parked.
- `loadDirect` in `cmd/auth1/direct.go` (for `config check` and `serve`) loads the templates and secret
  files and refuses a channel in use without its transport (a phone type with empty `calling_codes` needs
  none, but uses a configured gateway and is warned of without one, since phones verified before are still
  told of a support change); it warns once per type with no default-locale template (notices by email alone
  when email is in use, the `ToAll` ones by SMS too).
- `config check` prints the warnings to stderr without failing.
- `config.Validate` checks `smtp.port`, `smtp.from`, `username`/`password_file` together and `sms.url`
  (https outside development).
- `serveDeps.smtpRootCAs` trusts a test server; `internal/testing/smtptest` is an in-process SMTP server
  (STARTTLS, implicit or none, AUTH PLAIN, scripted `Reply`, `Hang`).
- The example templates are `testdata/example/templates` (`TestExampleTemplatesComplete`);
  `cmd/auth1/direct_test.go` runs `serve` end to end (`directEnv`, `captureStdout` for the logs).

## Notification adapter (TDD-06 §8.1)

- `internal/adapters/delivery/notification.Adapter` (`notification.New`, refusing a URL that is not absolute
  http or https or holds user information) POSTs the row's `DeliveryRequest` plus `resolver: "auth1"`,
  references only (it never resolves: the notification service calls the resolver hook), with `Content-Type:
  application/json`, `Idempotency-Key: <request_id>`, `User-Agent: auth1/<version>` and the stored
  `traceparent` (`app.DeliveryRequest.Traceparent`, kept by the claim) when there is one that is a valid
  header value (the body carries it either way).
- Authentication is the mesh's (`workload`): no token, and plain http to a sidecar is allowed in every
  environment.
- One send, bounded by its context and `DefaultTimeout` (10 s; `Options.Timeout`), no redirect followed, the
  answer read up to 64 KiB and discarded: the status decides.
- A 2xx is sent, or retried when its body is cut off; 408, 429, 5xx, a network or TLS failure or a send the
  context or timeout ends (`notification: timed out`) retry; any other status, 409 and 3xx included, parks,
  as does a request id that is not visible ASCII (before sending).
- Reasons are fixed texts with the status or the failure's class (`failure`: dns, refused, reset, tls
  certificate, tls) at most; `Options` and the adapter print the URL as scheme and host alone.
- `newDelivery` builds it, so `serve` accepts `adapter: notification` in every environment;
  `config.Validate` checks `delivery.notification.request_url` only for that adapter, and
  `warnResolverCallers` (logged by `serve`, printed by `config check`) warns when `service_auth.mode` is
  unset or no `service_auth.callers` entry has the hook's scope (`resolveScope`, from `gen.Operations`; the
  example has one).
- Tests: `internal/adapters/delivery/notification` (httptest) and `cmd/auth1/notification_test.go`
  (`TestServeNotificationAdapter`: `newNotificationStub`, 202 / 409 / 503 end to end).
