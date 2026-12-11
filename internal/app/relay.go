package app

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ErrClaimLost is returned by a DeliveryOutbox or EventOutbox outcome write when the row is no
// longer leased to the caller: its lease ran out and another relay claimed it, or it was finished.
var ErrClaimLost = errors.New("outbox claim lost")

// ClaimedDelivery is a delivery row leased to one relay (TDD-06 §3.2).
type ClaimedDelivery struct {
	Row DeliveryRow
	// Attempt is the row's attempts after the claim.
	Attempt int
	// Lease is when the claim's lease ends, as the claim set it. With Attempt it fences the outcome
	// write: a relay whose lease ran out, and whose row was claimed again, writes nothing, even when
	// an operator's retry has reset attempts since.
	Lease time.Time
}

// DeliveryClaim is what one DeliveryOutbox.Claim did.
type DeliveryClaim struct {
	// Rows are the rows leased to the caller.
	Rows []ClaimedDelivery
	// Locked counts the rows the claim locked: leased, dropped and parked. Fewer than asked means
	// no other row is due; as many means more may be.
	Locked int
	// Invalid are the rows parked because their body is not a delivery request.
	Invalid []uuid.UUID
}

// OutboxStats is the backlog of one destination that the relay reports (TDD-08 §5.2).
type OutboxStats struct {
	// OldestAge is the age of the oldest row neither published nor parked; zero when none.
	OldestAge time.Duration
	// Parked is the number of parked rows.
	Parked int
}

// DeliveryOutbox is the delivery relay's view of the outbox (TDD-06 §3.2). Each method is one
// short transaction of its own; none is open while the relay sends (G-4).
type DeliveryOutbox interface {
	// Claim locks up to n due rows and leases them for lease: their attempts grow by one and they
	// are not due again until the lease ends. Before leasing, it marks published, unsent, the rows
	// that can no longer work (a challenge not open, a notice older than 24 h), and parks rows
	// whose body is not a delivery request.
	Claim(ctx context.Context, n int, lease time.Duration) (DeliveryClaim, error)
	// Publish marks the row published, with lastError (empty when it was sent; the reason when
	// it was dropped).
	Publish(ctx context.Context, c ClaimedDelivery, lastError string) error
	// Retry makes the row due after delay, but no later than its request's deadline, with
	// reason as its last error.
	Retry(ctx context.Context, c ClaimedDelivery, delay time.Duration, reason string) error
	// Park parks the row with reason as its last error.
	Park(ctx context.Context, c ClaimedDelivery, reason string) error
	// Stats reads the delivery backlog.
	Stats(ctx context.Context) (OutboxStats, error)
}

// EventRow is a committed event as the relay publishes it (TDD-06 §1, §4).
type EventRow struct {
	// ID is the outbox row's id, the CloudEvent's id; consumers deduplicate on it.
	ID uuid.UUID
	// Type is the event type, also the routing key.
	Type string
	// AccountID is the account the event is about, the CloudEvent's subject.
	AccountID uuid.UUID
	// AccountVersion orders the account's events (I-8).
	AccountVersion int64
	// Time is the row's created_at: the writing transaction's time.
	Time time.Time
	// Data is the CloudEvent's data, as stored.
	Data json.RawMessage
	// TraceParent and TraceState are the writer's trace context; empty when none.
	TraceParent, TraceState string
}

// ClaimedEvent is an event row leased to one relay (TDD-06 §3.1).
type ClaimedEvent struct {
	Row EventRow
	// Attempt is the row's attempts after the claim.
	Attempt int
	// Lease is when the claim's lease ends; with Attempt it fences the outcome write, as
	// ClaimedDelivery's does.
	Lease time.Time
}

// EventClaim is what one EventOutbox.Claim did.
type EventClaim struct {
	// Rows are the rows leased to the caller, at most one per account.
	Rows []ClaimedEvent
	// Locked counts the rows the claim locked. Fewer than asked means no other row is due.
	Locked int
}

// EventOutbox is the event relay's view of the outbox (TDD-06 §3.1). Each method is one short
// transaction of its own; none is open while the relay publishes (G-4).
type EventOutbox interface {
	// Claim locks up to n due rows, each with no earlier unpublished event of its account, parked
	// or leased, and leases them for lease: their attempts grow by one and they are not due
	// again until the lease ends. A leased row is unpublished, so the later rows of its account
	// stay unclaimable until it is published (I-8).
	Claim(ctx context.Context, n int, lease time.Duration) (EventClaim, error)
	// Publish marks the row published.
	Publish(ctx context.Context, c ClaimedEvent) error
	// Retry makes the row due after delay, with reason as its last error.
	Retry(ctx context.Context, c ClaimedEvent, delay time.Duration, reason string) error
	// Defer is Retry for an outage: it also gives the claim's attempt back, so an outage never
	// counts toward max_attempts (TDD-06 §3.1).
	Defer(ctx context.Context, c ClaimedEvent, delay time.Duration, reason string) error
	// Park parks the row with reason as its last error.
	Park(ctx context.Context, c ClaimedEvent, reason string) error
	// Stats reads the event backlog.
	Stats(ctx context.Context) (OutboxStats, error)
}

// The EventPublisher failures.
var (
	// ErrBrokerUnavailable: the publisher is not connected, lost the connection before the
	// broker confirmed, or got no confirm in time. An outage: the relay never parks for it.
	ErrBrokerUnavailable = errors.New("broker unavailable")
	// ErrPublishRejected: the broker refused the event (a nack).
	ErrPublishRejected = errors.New("broker rejected the event")
)

// EventPublisher publishes events to the broker (TDD-06 §4). The adapter builds the CloudEvent.
type EventPublisher interface {
	// Publish publishes row as a CloudEvent with dataVersion and returns nil only once the broker
	// confirmed it. A failure matches ErrBrokerUnavailable or ErrPublishRejected, or is an
	// error of the row itself (data that cannot be published).
	Publish(ctx context.Context, row EventRow, dataVersion int) error
	// Connected reports whether the publisher holds a connection to the broker. The relay claims
	// nothing while it does not, so an outage spends no attempts (TDD-06 §3.1).
	Connected() bool
}

// ErrNotParked is returned by ParkedOutbox.Retry and Skip for a row that is not parked: pending,
// leased, published or unknown. Operators act only on parked rows (TDD-08 §1).
var ErrNotParked = errors.New("outbox row not parked")

// ParkedRow is a parked outbox row as operators see it: no body, which may name personal
// references (G-6).
type ParkedRow struct {
	ID          uuid.UUID
	Destination string // event or delivery
	Type        string
	// Subject is the account, for an event; zero for a delivery with none.
	Subject   uuid.UUID
	Attempts  int
	ParkedAt  time.Time
	LastError string
}

// ParkedOutbox is the operator's view of the parked outbox rows (TDD-06 §3.1, TDD-08 §1).
type ParkedOutbox interface {
	// ListParked returns up to limit parked rows, oldest parked first.
	ListParked(ctx context.Context, limit int) ([]ParkedRow, error)
	// Retry makes a parked row due again now, with its attempts reset, and returns it as it was.
	Retry(ctx context.Context, id uuid.UUID) (ParkedRow, error)
	// Skip marks a parked row published, unsent, with last_error 'skipped by operator', and
	// returns it as it was. A skipped event no longer holds back its account's later events.
	Skip(ctx context.Context, id uuid.UUID) (ParkedRow, error)
}
