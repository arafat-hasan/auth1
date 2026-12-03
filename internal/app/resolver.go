package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// OpenSecret is an open challenge's secret, an OTP or a link token, with what the resolver needs
// to build a link from it: the challenge's purpose and the client of its flow. It prints, logs and
// marshals without its value.
type OpenSecret struct {
	Value    string
	Purpose  flow.Purpose
	ClientID string
}

// String describes the secret without its value.
func (s OpenSecret) String() string {
	return fmt.Sprintf("OpenSecret{value: [redacted], purpose: %q, client: %q}", s.Purpose, s.ClientID)
}

// GoString is String.
func (s OpenSecret) GoString() string { return s.String() }

// Format writes String for every verb.
func (s OpenSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue implements slog.LogValuer with String.
func (s OpenSecret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries the value.
func (s OpenSecret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ResolverStore reads what the resolver hands out (TDD-06 §6). Every method is one read: it takes
// no lock and writes nothing (I-15), and every time it compares is the store's. A value that is
// not there, or no longer open, is found false with no error.
type ResolverStore interface {
	// Request returns the delivery row whose request id is requestID (rule 1).
	Request(ctx context.Context, requestID string) (DeliveryRow, bool, error)
	// ChallengeSecret returns the secret of challenge id while it is open (rule 2).
	ChallengeSecret(ctx context.Context, id uuid.UUID) (OpenSecret, bool, error)
	// ChallengeTarget returns the target value of challenge id while it is open (rule 2).
	ChallengeTarget(ctx context.Context, id uuid.UUID) (string, bool, error)
	// Identifier returns the value of identifier id while it is current or, when retiredWithin is
	// above 0, retired less than retiredWithin ago (rule 3).
	Identifier(ctx context.Context, id uuid.UUID, retiredWithin time.Duration) (string, bool, error)
	// DisplayName returns the display name of account id unless it is deleted (rule 4).
	DisplayName(ctx context.Context, accountID uuid.UUID) (string, bool, error)
}

// AuditDeliveryResolve is the audit action of a call to the resolver hook (TDD-06 §6).
const AuditDeliveryResolve = "delivery.resolve"

// ResolveResult says how much of a hook call resolved, the result label of
// auth1_resolver_requests_total.
type ResolveResult string

// The results.
const (
	// ResolveOK: every reference resolved.
	ResolveOK ResolveResult = "ok"
	// ResolvePartial: some did.
	ResolvePartial ResolveResult = "partial"
	// ResolveDenied: none did.
	ResolveDenied ResolveResult = "denied"
)

// HookRequest is a call to the resolver hook (POST /v1/hooks/delivery/resolve). It formats and
// logs as anything else would: it holds references, never values.
type HookRequest struct {
	RequestID  string
	Type       string
	References []string
	// CallerID is the calling service's workload identity or client id; OnBehalf its
	// Auth1-Actor, verbatim.
	CallerID string
	OnBehalf string
}

// Resolution is the answer to a hook call: the values of the references that resolved, how many
// distinct references resolved and how many were omitted, and the result. It prints, logs and
// marshals with its counts and result only, never a value.
type Resolution struct {
	Values   map[string]string
	Resolved int
	Omitted  int
	Result   ResolveResult
}

// String describes the resolution without its values.
func (r Resolution) String() string {
	return fmt.Sprintf("Resolution{result: %s, resolved: %d, omitted: %d}", r.Result, r.Resolved, r.Omitted)
}

// GoString is String.
func (r Resolution) GoString() string { return r.String() }

// Format writes String for every verb.
func (r Resolution) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// LogValue implements slog.LogValuer with String.
func (r Resolution) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries a value.
func (r Resolution) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// ResolverOptions are the resolver's dependencies.
type ResolverOptions struct {
	Store ResolverStore
	Audit AuditWriter
	// Links is each client's link_base_url, by client id.
	Links map[string]string
	// RetiredWindow is delivery.retired_address_window: how long after it is retired an identifier
	// still resolves as a notice's recipient (rule 3).
	RetiredWindow time.Duration
	Logger        *slog.Logger
}

// Resolver resolves delivery references under the rules of TDD-06 §6: only references that appear
// in the delivery row the request id names (rule 1), and only while they are open (rules 2–4).
// It reads only (I-15), and never logs, audits or returns an error holding a value.
type Resolver struct {
	o ResolverOptions
}

// NewResolver returns the resolver, or an error for a missing dependency or a window not above 0.
func NewResolver(o ResolverOptions) (*Resolver, error) {
	var missing []string
	if o.Store == nil {
		missing = append(missing, "store")
	}
	if o.Audit == nil {
		missing = append(missing, "audit")
	}
	if o.Logger == nil {
		missing = append(missing, "logger")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("resolver: missing %s", strings.Join(missing, ", "))
	}
	if o.RetiredWindow <= 0 {
		return nil, errors.New("resolver: the retired address window must be above 0")
	}
	o.Links = maps.Clone(o.Links)
	return &Resolver{o: o}, nil
}

// Resolve implements DeliveryResolver, for the adapters that resolve in process (TDD-06 §8): the
// rules of the hook without its type check, audit or count. A store failure is
// ErrResolverUnavailable, so the send is retried; so is a value that cannot be opened, which is
// logged, since a key restored to the keyring lets a later attempt succeed before the deadline.
func (r *Resolver) Resolve(ctx context.Context, requestID string, refs []string) (map[string]string, error) {
	row, found, err := r.o.Store.Request(ctx, requestID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResolverUnavailable, err)
	}
	if !found {
		return map[string]string{}, nil
	}
	values, err := r.resolve(ctx, row, unique(refs))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResolverUnavailable, err)
	}
	return values, nil
}

// Hook answers a call to the resolver hook and audits it, outside any transaction. A type other
// than the row's resolves nothing. A store failure is returned as it is and not audited:
// UNAVAILABLE when the store could not be reached, and a server fault when a stored value cannot
// be opened (which resolve logs). A lost audit entry is logged, and the answer stands.
func (r *Resolver) Hook(ctx context.Context, req HookRequest) (Resolution, error) {
	row, found, err := r.o.Store.Request(ctx, req.RequestID)
	if err != nil {
		return Resolution{}, fmt.Errorf("resolve: %w", err)
	}
	refs := unique(req.References)
	values := map[string]string{}
	if found && row.Request.Type == req.Type {
		if values, err = r.resolve(ctx, row, refs); err != nil {
			return Resolution{}, fmt.Errorf("resolve: %w", err)
		}
	}
	res := Resolution{Values: values, Resolved: len(values), Omitted: len(refs) - len(values)}
	switch {
	case res.Resolved == 0:
		res.Result = ResolveDenied
	case res.Omitted == 0:
		res.Result = ResolveOK
	default:
		res.Result = ResolvePartial
	}
	e := AuditEntry{
		AccountID: row.AccountID, ActorKind: ActorService, ActorID: req.CallerID, OnBehalf: req.OnBehalf,
		Action: AuditDeliveryResolve, Outcome: OutcomeSuccess,
		Details: map[string]any{"request_id": req.RequestID, "resolved": res.Resolved, "omitted": res.Omitted},
	}
	if res.Result == ResolveDenied {
		e.Outcome = OutcomeFailure
	}
	if err := r.o.Audit.Write(ctx, e); err != nil {
		r.o.Logger.LogAttrs(ctx, slog.LevelError, "audit write failed",
			slog.String("action", e.Action), slog.String("error", err.Error()))
	}
	return res, nil
}

// resolve returns the values of refs, which hold no repeats, that the row carries and that are
// open. A value that cannot be opened is logged with its reference, never the value.
func (r *Resolver) resolve(ctx context.Context, row DeliveryRow, refs []string) (map[string]string, error) {
	carried := carriedRefs(row.Request)
	// A notice's request id is its row id (TDD-06 §5); only a notice reaches a retired address.
	var within time.Duration
	if row.Request.RequestID == row.ID.String() {
		within = r.o.RetiredWindow
	}
	values := make(map[string]string, len(refs))
	for _, ref := range refs {
		if !carried[ref] {
			continue // rule 1: auth1 resolves only what it asked to send
		}
		v, ok, err := r.value(ctx, ref, within)
		if err != nil {
			if errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrCiphertextInvalid) || errors.Is(err, ErrPlaceInvalid) {
				// A reference holds an id, never a value, so the log may name it.
				r.o.Logger.LogAttrs(ctx, slog.LevelError, "resolver: stored value cannot be opened",
					slog.String("reference", ref), slog.String("error", err.Error()))
			}
			return nil, err
		}
		if ok {
			values[ref] = v
		}
	}
	return values, nil
}

// value resolves one reference under rules 2–4.
func (r *Resolver) value(ctx context.Context, ref string, retiredWithin time.Duration) (string, bool, error) {
	kind, id, ok := parseRef(ref)
	if !ok {
		return "", false, nil
	}
	switch kind {
	case "identifier":
		return r.o.Store.Identifier(ctx, id, retiredWithin)
	case "challenge-target":
		return r.o.Store.ChallengeTarget(ctx, id)
	case "display-name":
		return r.o.Store.DisplayName(ctx, id)
	case "secret":
		s, ok, err := r.o.Store.ChallengeSecret(ctx, id)
		return s.Value, ok, err
	case "link":
		s, ok, err := r.o.Store.ChallengeSecret(ctx, id)
		if err != nil || !ok {
			return "", false, err
		}
		base, known := r.o.Links[s.ClientID]
		path := linkPath(s.Purpose)
		if !known || base == "" || path == "" {
			return "", false, nil
		}
		return strings.TrimSuffix(base, "/") + path + "#token=" + s.Value, true, nil
	}
	return "", false, nil
}

// parseRef splits ref, auth1:<kind>:<id>, with the id in its canonical form.
func parseRef(ref string) (kind string, id uuid.UUID, ok bool) {
	rest, found := strings.CutPrefix(ref, refPrefix)
	if !found {
		return "", uuid.Nil, false
	}
	kind, rawID, found := strings.Cut(rest, ":")
	if !found {
		return "", uuid.Nil, false
	}
	if parsed, err := uuid.Parse(rawID); err == nil && parsed.String() == rawID {
		return kind, parsed, true
	}
	return "", uuid.Nil, false
}

// linkPath is the path under link_base_url of a link for purpose, or "" when the purpose has no
// link (TDD-06 §5, TDD-02 §2.2).
func linkPath(p flow.Purpose) string {
	switch p {
	case flow.PurposeVerifyIdentifier, flow.PurposeResume, flow.PurposeEmailChangeOld, flow.PurposeEmailChangeNew:
		return "/verify"
	case flow.PurposeResetLink:
		return "/reset"
	case flow.PurposeInvitation:
		return "/invitation"
	}
	return ""
}

// carriedRefs is the set of references the request carries: its recipient and its string
// variables.
func carriedRefs(req DeliveryRequest) map[string]bool {
	set := map[string]bool{req.Recipient: true}
	for _, v := range req.Variables {
		if s, ok := v.(string); ok && strings.HasPrefix(s, refPrefix) {
			set[s] = true
		}
	}
	return set
}

// unique returns refs without repeats, in their first order.
func unique(refs []string) []string {
	seen := make(map[string]bool, len(refs))
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}
