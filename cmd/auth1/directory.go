package main

import (
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newDirectory builds the directory (TDD-05 §5) on the database: reads through
// postgres.Directory, search values normalised by the registry, each call audited.
func newDirectory(p registrationParts) (*app.Directory, error) {
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	return app.NewDirectory(app.DirectoryDeps{
		Store:    postgres.NewDirectory(p.db, crypto.NewFieldCrypto(p.keys.fields), bidx),
		Registry: p.registry, Audit: postgres.NewAudit(p.db), Logger: p.logger,
	})
}
