package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// ScopeDirectoryIdentifiers lets a directory caller see identifier values (SDD D-13, TDD-05 §5).
const ScopeDirectoryIdentifiers = "directory:read:identifiers"

// The audit actions of the directory operations (TDD-05 §5: directory_<op>).
const (
	AuditDirectoryBatchGet = "directory_batch_get"
	AuditDirectorySearch   = "directory_search"
	AuditDirectoryList     = "directory_list"
)

// DirectoryQuery says what a directory read returns. Deleted accounts are read only with
// IncludeDeleted (SDD D-14); identifiers, and their values, only with Values.
type DirectoryQuery struct {
	IncludeDeleted bool
	Values         bool
}

// DirectoryIdentifier is a current identifier in a directory record, its value decrypted. It
// prints, logs and marshals without the value.
type DirectoryIdentifier struct {
	Type       string
	Value      string
	VerifiedAt *time.Time // nil while unverified
}

// String describes the identifier without its value.
func (i DirectoryIdentifier) String() string {
	return fmt.Sprintf("DirectoryIdentifier{type: %s, verified: %t, value: [redacted]}", i.Type, i.VerifiedAt != nil)
}

// GoString is String.
func (i DirectoryIdentifier) GoString() string { return i.String() }

// Format writes String for every verb.
func (i DirectoryIdentifier) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, i.String()) }

// LogValue implements slog.LogValuer with String.
func (i DirectoryIdentifier) LogValue() slog.Value { return slog.StringValue(i.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries the value.
func (i DirectoryIdentifier) MarshalText() ([]byte, error) { return []byte(i.String()), nil }

// DirectoryRecord is an account as the directory answers it (TDD-05 §5). Identifiers is nil
// unless the read asked for values; then it holds the current identifiers, in the order the store
// gives (DirectoryStore: by type), and is never nil, which Directory ensures whatever the store
// returns. It prints, logs and marshals without the display name and the identifiers.
type DirectoryRecord struct {
	ID           uuid.UUID
	DisplayName  string
	Status       account.Status
	StatusReason string     // empty unless suspended or banned
	StatusUntil  *time.Time // suspended only
	Roles        []string   // sorted
	Locale       string
	MFAEnrolled  bool // a confirmed TOTP factor
	CreatedAt    time.Time
	Version      int64
	Identifiers  []DirectoryIdentifier
}

// String describes the record without its personal data.
func (r DirectoryRecord) String() string {
	return fmt.Sprintf("DirectoryRecord{id: %s, status: %s, version: %d, identifiers: %d, display name: [redacted]}",
		r.ID, r.Status, r.Version, len(r.Identifiers))
}

// GoString is String.
func (r DirectoryRecord) GoString() string { return r.String() }

// Format writes String for every verb.
func (r DirectoryRecord) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// LogValue implements slog.LogValuer with String.
func (r DirectoryRecord) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries a value.
func (r DirectoryRecord) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// DirectoryBatch answers a batch get: the accounts found, in request order, and the ids not
// found, in request order.
type DirectoryBatch struct {
	Accounts []DirectoryRecord
	NotFound []uuid.UUID
}

// DirectoryPage answers a list: a page of accounts by id, and the cursor of the next page, ""
// on the last.
type DirectoryPage struct {
	Accounts   []DirectoryRecord
	NextCursor string
}

// DirectoryStore reads directory records (TDD-05 §5). Each method reads one snapshot, takes no
// lock and writes nothing. Deleted accounts are read only with q.IncludeDeleted; identifiers are
// read, and their values decrypted, only with q.Values, and then sorted by type. Inside
// UnitOfWork.Do a method reads through the transaction, and the record of an account locked there
// has the version the commit will set, counting the events written so far.
type DirectoryStore interface {
	// Records returns the records of the accounts ids names, in any order; an id with no account
	// (or a deleted one, without q.IncludeDeleted) is left out.
	Records(ctx context.Context, ids []uuid.UUID, q DirectoryQuery) ([]DirectoryRecord, error)
	// FindVerified returns the record of the account holding the normalised value of idType as a
	// verified, current identifier: none or one (I-1).
	FindVerified(ctx context.Context, idType, normalised string, q DirectoryQuery) ([]DirectoryRecord, error)
	// List returns at most limit records matching f with an id above after (uuid.Nil: from the
	// first), by id ascending.
	List(ctx context.Context, f ListFilter, after uuid.UUID, limit int, q DirectoryQuery) ([]DirectoryRecord, error)
}

// DirectoryDeps are the directory's dependencies.
type DirectoryDeps struct {
	Store    DirectoryStore
	Registry *identifier.Registry
	Audit    AuditWriter
	Logger   *slog.Logger
}

// Directory serves the directory operations (SDD D-14, TDD-05 §5) to service callers that hold
// directory:read, which the caller middleware has checked. Values are read only for callers with
// directory:read:identifiers. Every call that reaches it writes one audit entry, outside any
// transaction, with counts and the values flag, or the code of its failure, never a value (G-6).
// A call whose audit entry cannot be written is logged; a call that would have succeeded then
// fails UNAVAILABLE and answers nothing. Reads open no transaction.
type Directory struct {
	d DirectoryDeps
}

// NewDirectory returns the directory, or an error naming a missing dependency.
func NewDirectory(d DirectoryDeps) (*Directory, error) {
	var missing []string
	for _, m := range []struct {
		name string
		nil  bool
	}{{"store", d.Store == nil}, {"registry", d.Registry == nil}, {"audit", d.Audit == nil}, {"logger", d.Logger == nil}} {
		if m.nil {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("directory: missing %s", strings.Join(missing, ", "))
	}
	return &Directory{d: d}, nil
}

// errAuditLost answers a directory call whose audit entry could not be written.
var errAuditLost = &domain.Error{Code: domain.CodeUnavailable, Detail: "The service is temporarily unavailable.",
	RetryAfter: time.Second}

// errLimit refuses a list limit below 1. The handler checks the contract's bounds first, so only
// a caller of the use case that skips them sees it.
var errLimit = &domain.Error{
	Code:   domain.CodeValidationFailed,
	Detail: "The limit must be at least 1.",
	Fields: []domain.FieldError{{Field: "limit", Code: domain.FieldNotAllowed}},
}

// query is the store query for c.
func query(c ServiceCaller, includeDeleted bool) DirectoryQuery {
	return DirectoryQuery{IncludeDeleted: includeDeleted, Values: c.Has(ScopeDirectoryIdentifiers)}
}

// shape makes the records say what q asked for, whatever the store returned: Identifiers is nil
// without q.Values and never nil with it, so a record with no identifiers still answers
// "identifiers": [] to a caller that may see them, and none leaks to one that may not.
func shape(recs []DirectoryRecord, q DirectoryQuery) []DirectoryRecord {
	for i := range recs {
		switch {
		case !q.Values:
			recs[i].Identifiers = nil
		case recs[i].Identifiers == nil:
			recs[i].Identifiers = []DirectoryIdentifier{}
		}
	}
	return recs
}

// audit writes the call's entry. An entry that cannot be written is logged, and fails the call.
func (d *Directory) audit(ctx context.Context, c ServiceCaller, action string, outcome Outcome, details map[string]any) error {
	if err := d.d.Audit.Write(ctx, AuditEntry{
		ActorKind: ActorService, ActorID: c.ID, OnBehalf: c.Actor, Action: action, Outcome: outcome, Details: details,
	}); err != nil {
		d.d.Logger.LogAttrs(ctx, slog.LevelError, "audit write failed",
			slog.String("action", action), slog.String("outcome", string(outcome)), slog.String("error", err.Error()))
		return fmt.Errorf("%w: audit: %w", errAuditLost, err)
	}
	return nil
}

// fail audits a call that fails with err as a failure with code, and returns err: the call's
// answer stays err even when the entry cannot be written (audit logs that).
func (d *Directory) fail(ctx context.Context, c ServiceCaller, action string, code domain.Code, err error) error {
	_ = d.audit(ctx, c, action, OutcomeFailure, map[string]any{"code": string(code)})
	return err
}

// BatchGet returns the accounts ids names (TDD-05 §5), in request order, and the ids not found.
func (d *Directory) BatchGet(ctx context.Context, c ServiceCaller, ids []uuid.UUID, includeDeleted bool) (DirectoryBatch, error) {
	q := query(c, includeDeleted)
	recs, err := d.d.Store.Records(ctx, ids, q)
	if err != nil {
		return DirectoryBatch{}, d.fail(ctx, c, AuditDirectoryBatchGet, domain.CodeUnavailable,
			fmt.Errorf("directory batch get: %w", err))
	}
	byID := make(map[uuid.UUID]DirectoryRecord, len(recs))
	for _, r := range shape(recs, q) {
		byID[r.ID] = r
	}
	b := DirectoryBatch{Accounts: []DirectoryRecord{}, NotFound: []uuid.UUID{}}
	for _, id := range ids {
		if r, ok := byID[id]; ok {
			b.Accounts = append(b.Accounts, r)
		} else {
			b.NotFound = append(b.NotFound, id)
		}
	}
	if err := d.audit(ctx, c, AuditDirectoryBatchGet, OutcomeSuccess, map[string]any{
		"count": len(b.Accounts), "requested": len(ids), "not_found": len(b.NotFound), "values": q.Values,
	}); err != nil {
		return DirectoryBatch{}, err
	}
	return b, nil
}

// Search returns the account holding value, normalised as idType, as a verified, current
// identifier (TDD-05 §5): none or one. A type the policy does not configure, or a value that does
// not normalise (IDENTIFIER_NOT_ALLOWED), returns none; any other error fails the call.
func (d *Directory) Search(ctx context.Context, c ServiceCaller, idType, value string, includeDeleted bool) ([]DirectoryRecord, error) {
	q := query(c, includeDeleted)
	recs := []DirectoryRecord{}
	if normalised, err := d.d.Registry.Normalise(idType, value); err == nil {
		found, err := d.d.Store.FindVerified(ctx, idType, normalised, q)
		if err != nil {
			return nil, d.fail(ctx, c, AuditDirectorySearch, domain.CodeUnavailable,
				fmt.Errorf("directory search: %w", err))
		}
		recs = append(recs, shape(found, q)...)
	} else if de := (*domain.Error)(nil); !errors.As(err, &de) || de.Code != domain.CodeIdentifierNotAllowed {
		code := domain.CodeUnavailable
		if de != nil {
			code = de.Code
		}
		return nil, d.fail(ctx, c, AuditDirectorySearch, code, fmt.Errorf("directory search: %w", err))
	}
	if err := d.audit(ctx, c, AuditDirectorySearch, OutcomeSuccess, map[string]any{
		"count": len(recs), "values": q.Values,
	}); err != nil {
		return nil, err
	}
	return recs, nil
}

// List returns a page of at most limit accounts matching f, after cursor ("" for the first
// page), by id ascending (TDD-05 §5). A cursor not issued for exactly f, or a limit below 1, is
// VALIDATION_FAILED, and audited as a failure.
func (d *Directory) List(ctx context.Context, c ServiceCaller, f ListFilter, cursor string, limit int) (DirectoryPage, error) {
	if limit < 1 {
		return DirectoryPage{}, d.refuse(ctx, c, errLimit)
	}
	after := uuid.Nil
	if cursor != "" {
		last, err := DecodeCursor(cursor, f)
		if err != nil {
			return DirectoryPage{}, d.refuse(ctx, c, err)
		}
		after = last
	}
	q := query(c, f.IncludeDeleted)
	recs, err := d.d.Store.List(ctx, f, after, limit+1, q)
	if err != nil {
		return DirectoryPage{}, d.fail(ctx, c, AuditDirectoryList, domain.CodeUnavailable,
			fmt.Errorf("directory list: %w", err))
	}
	p := DirectoryPage{Accounts: shape(recs, q)}
	if p.Accounts == nil {
		p.Accounts = []DirectoryRecord{}
	}
	if len(recs) > limit {
		p.Accounts = recs[:limit]
		p.NextCursor = EncodeCursor(p.Accounts[limit-1].ID, f)
	}
	if err := d.audit(ctx, c, AuditDirectoryList, OutcomeSuccess, map[string]any{
		"count": len(p.Accounts), "values": q.Values,
	}); err != nil {
		return DirectoryPage{}, err
	}
	return p, nil
}

// refuse audits a list refused with the VALIDATION_FAILED err and returns err, or UNAVAILABLE
// when the entry cannot be written: a refusal is an answer, which a lost entry withholds.
func (d *Directory) refuse(ctx context.Context, c ServiceCaller, err error) error {
	if aerr := d.audit(ctx, c, AuditDirectoryList, OutcomeFailure, map[string]any{
		"code": string(domain.CodeValidationFailed),
	}); aerr != nil {
		return aerr
	}
	return err
}
