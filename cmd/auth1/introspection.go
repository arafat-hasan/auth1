package main

import (
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
)

// newIntrospection builds introspection (TDD-04 §6): tokens.Validator over the published keys for
// steps 1–2 and one session read through postgres.Sessions for step 3.
func newIntrospection(p registrationParts, keys app.PublicKeys) (*app.Introspection, error) {
	validator, err := tokens.NewValidator(tokenConfig(p.cfg), keys, system.Clock{})
	if err != nil {
		return nil, err
	}
	return app.NewIntrospection(app.IntrospectionDeps{
		Tokens: validator, Store: postgres.NewSessions(p.db, crypto.NewFieldCrypto(p.keys.fields)), Logger: p.logger,
	})
}
