package app

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// The ports of the operator commands (TDD-08 §1), which internal/ops implements over them. The
// outbox's is ParkedOutbox.

// PublishedKey is a signing key as signing_keys records it (TDD-04 §5.2).
type PublishedKey struct {
	Kid              string
	Alg              string
	FirstPublishedAt time.Time
	ActivatedAt      *time.Time // the last load at which it signed
	RetiredAt        *time.Time
	// Waited says that it was first published at least the asked wait ago, so I-14 lets it sign.
	Waited bool
}

// OperatorKeys is the operator's view of the published signing keys (TDD-04 §5.3).
type OperatorKeys interface {
	// PublishedKeys returns every key of signing_keys, by first publication. Waited is judged
	// against minPublish by the database's clock.
	PublishedKeys(ctx context.Context, minPublish time.Duration) ([]PublishedKey, error)
	// ForcePublished makes the key count as published minPublish ago, recording it when no
	// replica has yet, and reports whether that changed anything: a key that had waited keeps its
	// time.
	ForcePublished(ctx context.Context, key SigningKeyRecord, minPublish time.Duration) (bool, error)
}

// ErrAccountUnknown is returned by the operator commands for an id that is no account's.
var ErrAccountUnknown = errors.New("no such account")

// RevokedSessions is how many sessions of an account a batch revoked, at least one.
type RevokedSessions struct {
	AccountID uuid.UUID
	Count     int
}

// OperatorSessions revokes sessions for an operator (TDD-04 §2). A batch needs the caller's
// transaction; it locks the accounts, in id order, so that their events can be written.
type OperatorSessions interface {
	// Now returns the database's time, a run's cut-off.
	Now(ctx context.Context) (time.Time, error)
	// OpenSince reports whether another transaction of the service that began up to before is open:
	// a sign-in in it may still commit a session created then.
	OpenSince(ctx context.Context, before time.Time) (bool, error)
	// RevokeBatch revokes, for reason operator, the live sessions created up to before of the
	// first limit accounts past after that have any. It returns what it revoked by account id, and
	// the last account it looked at; uuid.Nil when none was left.
	RevokeBatch(ctx context.Context, before time.Time, after uuid.UUID, limit int) ([]RevokedSessions, uuid.UUID, error)
	// RevokeAccount revokes every live session of the account and returns how many, or
	// ErrAccountUnknown when there is no such account.
	RevokeAccount(ctx context.Context, id uuid.UUID) (int, error)
}

// FieldResealer is field encryption that also says which ciphertexts are under the active key.
type FieldResealer interface {
	FieldCrypto
	// ActiveKey returns the active key's id and the first bytes of every ciphertext Seal makes
	// under it, which no other key's ciphertext shares.
	ActiveKey() (id uint16, header []byte)
}

// ResealedPage is one step of a re-encryption.
type ResealedPage struct {
	Resealed int // values this step moved to the active key
	// Left are values to look at again: locked, or changed since they were read.
	Left       int
	Unreadable int // values that cannot be opened
	// UnreadableRows names the rows of Unreadable whose key is a uuid, as "<table>.<column> <row id>".
	UnreadableRows []string
	// Next continues the column; nil after its last page.
	Next []string
}

// OperatorFields re-encrypts the encrypted columns under the active key (TDD-01 §3.1). It takes no
// account lock and moves no version.
type OperatorFields interface {
	// ActiveKey returns the id of the key Reseal moves values to.
	ActiveKey() uint16
	// Columns are the encrypted columns, as "<table>.<column>".
	Columns() []string
	// Reseal reads up to limit (at least 1) rows of column past after (nil: from the start) and rewrites the
	// values under another key that nobody has changed or holds meanwhile.
	Reseal(ctx context.Context, column string, after []string, limit int) (ResealedPage, error)
}

// ErrServiceRunning is returned by OperatorIndexes.Exclude while another session of the service's
// database role is connected.
var ErrServiceRunning = errors.New("another session of the service's database role is connected: stop every replica first")

// ErrIndexConflict is returned by OperatorIndexes.Rebuild when two accounts hold one verified
// value. The error names the identifiers' ids.
var ErrIndexConflict = errors.New("two accounts hold the same verified identifier")

// ErrIndexUnreadable is returned by OperatorIndexes.Rebuild when values cannot be opened, so that their
// index cannot be computed. The error counts them and names the first rows.
var ErrIndexUnreadable = errors.New("values open under no key of the field keyring")

// BootstrapCaller is the caller of the bootstrap job's idempotency keys, which are
// "<BootstrapJob>:<email blind index in hexadecimal>" (TDD-02 §8.1).
const BootstrapCaller = bootstrapCaller

// RebuiltIndexes counts the rows a rebuild changed.
type RebuiltIndexes struct {
	Identifiers, Challenges, Sends, BootstrapKeys int
}

// OperatorIndexes recomputes the blind indexes under the configured key (TDD-01 §3.2), in the
// caller's transaction, which makes it all or nothing.
type OperatorIndexes interface {
	// Rebuild recomputes every index that differs. It refuses with ErrServiceRunning while the service
	// is running, and locks the tables against writers until the transaction ends.
	Rebuild(ctx context.Context) (RebuiltIndexes, error)
}

// ErrAccountNotDeleted is returned by OperatorAccounts.Erase for an account that is not deleted.
var ErrAccountNotDeleted = errors.New("the account is not deleted: close it first")

// ErasedAccount counts the rows an erasure replaced, deleted and cleared.
type ErasedAccount struct {
	Identifiers, Flows, Challenges, Sessions, Throttles, Messages, AuditRows int
	// Credentials are the password, the TOTP factor and the recovery codes, which only an account
	// that expired while pending still has.
	Credentials int
	// Unsent are those of Messages that had not been sent.
	Unsent int
}

// OperatorAccounts erases accounts on request (TDD-01 §5.1).
type OperatorAccounts interface {
	// Erase erases the personal data of the deleted account id in the caller's transaction, locking
	// the account. It returns ErrAccountUnknown or ErrAccountNotDeleted, having changed nothing.
	Erase(ctx context.Context, id uuid.UUID) (ErasedAccount, error)
}
