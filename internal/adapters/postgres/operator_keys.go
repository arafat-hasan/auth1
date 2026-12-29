package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

// PublishedKeys implements app.OperatorKeys.
func (s *SigningKeys) PublishedKeys(ctx context.Context, minPublish time.Duration) ([]app.PublishedKey, error) {
	rows, err := Conn(ctx, s.db).QueryContext(ctx, `
		SELECT kid, alg, first_published_at, activated_at, retired_at,
			first_published_at <= now() - make_interval(secs => ?)
		FROM signing_keys ORDER BY first_published_at, kid`, seconds(minPublish))
	if err != nil {
		return nil, fmt.Errorf("list signing keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []app.PublishedKey
	for rows.Next() {
		var k app.PublishedKey
		if err := rows.Scan(&k.Kid, &k.Alg, &k.FirstPublishedAt, &k.ActivatedAt, &k.RetiredAt, &k.Waited); err != nil {
			return nil, fmt.Errorf("list signing keys: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list signing keys: %w", err)
	}
	return out, nil
}

// ForcePublished implements app.OperatorKeys. It never moves a publication time forward, so a key
// that has waited goes on signing.
func (s *SigningKeys) ForcePublished(ctx context.Context, key app.SigningKeyRecord, minPublish time.Duration) (bool, error) {
	res, err := Conn(ctx, s.db).ExecContext(ctx, `
		INSERT INTO signing_keys (kid, alg, first_published_at) VALUES (?, ?, now() - make_interval(secs => ?))
		ON CONFLICT (kid) DO UPDATE SET first_published_at = EXCLUDED.first_published_at
		WHERE signing_keys.first_published_at > EXCLUDED.first_published_at`, key.Kid, key.Alg, seconds(minPublish))
	if err != nil {
		return false, fmt.Errorf("force signing key: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("force signing key: %w", err)
	}
	return n > 0, nil
}
