// Package notification is the notification delivery adapter (TDD-06 §8.1, SDD D-16): it POSTs a
// delivery row's request, references only, to the notification service with the request id as
// Idempotency-Key, once, and says whether it was sent, is to be retried or parked. It never
// resolves a reference: the notification service calls auth1's resolver hook at send time (§6).
// Neither the service's reply nor the URL's path and query is logged or kept in a reason.
package notification
