package ops

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

// The audit actions of the signing key commands.
const (
	ActionKeysList          = "keys.list"
	ActionKeysForceActivate = "keys.force_activate"
)

// ErrKeyNotUsable is returned by ForceActivate for a key that the keyring file does not hold as
// active or next: no replica would sign with it.
var ErrKeyNotUsable = errors.New("the keyring file has no active or next key with that kid")

// FileKey is a key of the signing keyring file (TDD-04 §5.1), without its key material.
type FileKey struct {
	Kid   string
	Alg   string
	State string // active, next or retired
}

// KeyStatus is a signing key as the file and the database know it.
type KeyStatus struct {
	Kid   string
	Alg   string
	State string // the file's; "" when the file no longer has the key
	// Published is the key's row of signing_keys; nil when no replica has published it yet.
	Published *app.PublishedKey
}

// Keys holds the operator commands on the signing keys (TDD-04 §5.3).
type Keys struct {
	store      app.OperatorKeys
	uow        app.UnitOfWork
	audit      app.AuditWriter
	file       []FileKey
	minPublish time.Duration
}

// NewKeys returns the commands for the keys of the keyring file, which must wait minPublish
// (keys.min_publish_before_use) before they sign. It refuses a missing dependency.
func NewKeys(store app.OperatorKeys, uow app.UnitOfWork, audit app.AuditWriter, file []FileKey, minPublish time.Duration) (*Keys, error) {
	if store == nil || uow == nil || audit == nil || len(file) == 0 || minPublish < 0 {
		return nil, errors.New("signing key commands: a store, a unit of work, an audit writer, the file's keys and a wait not below 0 are required")
	}
	return &Keys{store: store, uow: uow, audit: audit, file: file, minPublish: minPublish}, nil
}

// List returns the file's keys in its order, then the published keys that it no longer has.
func (k *Keys) List(ctx context.Context, actor string) ([]KeyStatus, error) {
	if err := CheckActor(actor); err != nil {
		return nil, err
	}
	r := run{audit: k.audit, actor: actor, action: ActionKeysList}
	published, err := k.store.PublishedKeys(ctx, k.minPublish)
	if err != nil {
		return nil, r.failed(ctx, nil, err)
	}
	out := make([]KeyStatus, 0, len(k.file)+len(published))
	for _, f := range k.file {
		s := KeyStatus{Kid: f.Kid, Alg: f.Alg, State: f.State}
		if i := slices.IndexFunc(published, func(p app.PublishedKey) bool { return p.Kid == f.Kid }); i >= 0 {
			s.Published = &published[i]
		}
		out = append(out, s)
	}
	for i, p := range published {
		if !slices.ContainsFunc(k.file, func(f FileKey) bool { return f.Kid == p.Kid }) {
			out = append(out, KeyStatus{Kid: p.Kid, Alg: p.Alg, Published: &published[i]})
		}
	}
	if err := r.succeeded(ctx, map[string]any{"count": len(out)}); err != nil {
		return nil, err
	}
	return out, nil
}

// ForceActivate lets the file's active or next key kid sign without the rest of its wait (I-14),
// and reports whether it still had any. Any other kid is ErrKeyNotUsable. Every replica takes the
// key up at its next check of the keyring, if it is the active one.
func (k *Keys) ForceActivate(ctx context.Context, actor, kid string) (bool, error) {
	if err := CheckActor(actor); err != nil {
		return false, err
	}
	r := run{audit: k.audit, actor: actor, action: ActionKeysForceActivate}
	i := slices.IndexFunc(k.file, func(f FileKey) bool { return f.Kid == kid && (f.State == "active" || f.State == "next") })
	if i < 0 {
		// The kid is whatever was typed, so the entry does not repeat it.
		return false, r.failed(ctx, nil, ErrKeyNotUsable)
	}
	var changed bool
	err := k.uow.Do(ctx, func(ctx context.Context) error {
		var err error
		if changed, err = k.store.ForcePublished(ctx, app.SigningKeyRecord{Kid: kid, Alg: k.file[i].Alg}, k.minPublish); err != nil {
			return err
		}
		return r.succeeded(ctx, map[string]any{"kid": kid, "changed": changed})
	})
	if err != nil {
		return false, r.failed(ctx, map[string]any{"kid": kid}, err)
	}
	return changed, nil
}
