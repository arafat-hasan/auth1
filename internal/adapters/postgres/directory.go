package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// Directory implements app.DirectoryStore on accounts, account_roles, totp_factors and identifiers
// (TDD-05 §5). Each method is one SELECT, so it reads one snapshot; it opens no transaction, takes
// no lock and writes nothing. Identifier values are selected, and opened, only when the query asks
// for them. In a transaction that locked an account, that account's record has the version the
// commit will set, so a use case answering with it reads it after its last event (TDD-05 §6).
type Directory struct {
	db   *bun.DB
	fc   app.FieldCrypto
	bidx app.BlindIndex
}

// NewDirectory returns the store on db, opening fields through fc and finding identifiers by
// bidx.
func NewDirectory(db *bun.DB, fc app.FieldCrypto, bidx app.BlindIndex) *Directory {
	return &Directory{db: db, fc: fc, bidx: bidx}
}

// Records implements app.DirectoryStore.
func (d *Directory) Records(ctx context.Context, ids []uuid.UUID, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	if len(ids) == 0 {
		return []app.DirectoryRecord{}, nil
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	recs, err := d.read(ctx, q, "a.id = ANY(?::uuid[])", "", pgdialect.Array(strs))
	if err != nil {
		return nil, fmt.Errorf("directory records: %w", err)
	}
	return recs, nil
}

// FindVerified implements app.DirectoryStore. It finds the account through
// identifiers_verified_unique, so at most one (I-1).
func (d *Directory) FindVerified(ctx context.Context, idType, normalised string, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	bidx, err := d.bidx.Compute(idType, []byte(normalised))
	if err != nil {
		return nil, fmt.Errorf("directory search: %w", err)
	}
	recs, err := d.read(ctx, q, `a.id = (SELECT i.account_id FROM identifiers i
		WHERE i.type = ? AND i.value_bidx = ? AND i.verified_at IS NOT NULL AND i.retired_at IS NULL)`, "", idType, bidx)
	if err != nil {
		return nil, fmt.Errorf("directory search: %w", err)
	}
	return recs, nil
}

// List implements app.DirectoryStore: a keyset walk on accounts by id.
func (d *Directory) List(ctx context.Context, f app.ListFilter, after uuid.UUID, limit int, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	where := []string{"a.id > ?"}
	args := []any{after}
	if len(f.Statuses) > 0 {
		statuses := make([]string, len(f.Statuses))
		for i, s := range f.Statuses {
			statuses[i] = string(s)
		}
		where, args = append(where, "a.status = ANY(?::text[])"), append(args, pgdialect.Array(statuses))
	}
	if len(f.Roles) > 0 {
		where = append(where, "EXISTS (SELECT 1 FROM account_roles fr WHERE fr.account_id = a.id AND fr.role = ANY(?::text[]))")
		args = append(args, pgdialect.Array(f.Roles))
	}
	if f.CreatedFrom != nil {
		where, args = append(where, "a.created_at >= ?"), append(args, *f.CreatedFrom)
	}
	if f.CreatedTo != nil {
		where, args = append(where, "a.created_at < ?"), append(args, *f.CreatedTo)
	}
	args = append(args, limit)
	recs, err := d.read(ctx, q, strings.Join(where, " AND "), " ORDER BY a.id LIMIT ?", args...)
	if err != nil {
		return nil, fmt.Errorf("directory list: %w", err)
	}
	return recs, nil
}

// read runs the one statement of a directory read: the accounts matching where (and the deleted
// rule of q), then tail (order and limit), with their roles, whether a TOTP factor is confirmed
// and, with q.Values, their current identifiers. It returns the records by id ascending.
func (d *Directory) read(ctx context.Context, q app.DirectoryQuery, where, tail string, args ...any) ([]app.DirectoryRecord, error) {
	if !q.IncludeDeleted {
		where = "(" + where + ") AND a.status <> 'deleted'"
	}
	query := `WITH acc AS (
		SELECT a.id, a.status, coalesce(a.status_reason, '') AS status_reason, a.status_until, a.display_name,
			a.locale, a.created_at, a.version
		FROM accounts a WHERE ` + where + tail + `)
	SELECT acc.id, acc.status, acc.status_reason, acc.status_until, acc.display_name, acc.locale, acc.created_at,
		acc.version,
		array(SELECT r.role FROM account_roles r WHERE r.account_id = acc.id ORDER BY r.role),
		EXISTS (SELECT 1 FROM totp_factors t WHERE t.account_id = acc.id AND t.confirmed_at IS NOT NULL)`
	if q.Values {
		query += `, i.id, i.type, i.value, i.verified_at
	FROM acc LEFT JOIN identifiers i ON i.account_id = acc.id AND i.retired_at IS NULL
	ORDER BY acc.id, i.type`
	} else {
		query += `
	FROM acc ORDER BY acc.id`
	}
	rows, err := Conn(ctx, d.db).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	recs := []app.DirectoryRecord{}
	for rows.Next() {
		var (
			r        app.DirectoryRecord
			status   string
			name     []byte
			until    sql.NullTime
			roles    []string
			idID     uuid.NullUUID
			idType   sql.NullString
			idValue  []byte
			verified sql.NullTime
		)
		dest := []any{&r.ID, &status, &r.StatusReason, &until, &name, &r.Locale, &r.CreatedAt, &r.Version,
			pgdialect.Array(&roles), &r.MFAEnrolled}
		if q.Values {
			dest = append(dest, &idID, &idType, &idValue, &verified)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		// A row after the first of an account only adds an identifier to it.
		if n := len(recs); n == 0 || recs[n-1].ID != r.ID {
			plain, err := d.fc.Open(app.NewPlace(tableAccounts, "display_name", r.ID), name)
			if err != nil {
				return nil, fmt.Errorf("display name: %w", err)
			}
			r.Status, r.DisplayName, r.StatusUntil, r.CreatedAt = account.Status(status), string(plain), timePtr(until), r.CreatedAt.UTC()
			r.Roles = roles
			if r.Roles == nil {
				r.Roles = []string{}
			}
			if q.Values {
				r.Identifiers = []app.DirectoryIdentifier{}
			}
			recs = append(recs, r)
		}
		if !idID.Valid {
			continue
		}
		value, err := d.fc.Open(app.NewPlace(tableIdentifiers, "value", idID.UUID), idValue)
		if err != nil {
			return nil, fmt.Errorf("identifier value: %w", err)
		}
		last := &recs[len(recs)-1]
		last.Identifiers = append(last.Identifiers, app.DirectoryIdentifier{
			Type: idType.String, Value: string(value), VerifiedAt: timePtr(verified),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if t := txFrom(ctx); t != nil {
		for i := range recs {
			if a := t.account(recs[i].ID); a != nil {
				recs[i].Version = a.next()
			}
		}
	}
	return recs, nil
}
