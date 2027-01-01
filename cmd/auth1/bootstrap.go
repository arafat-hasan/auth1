package main

import (
	"fmt"
	"os"
	"slices"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
)

// loadBootstrap reads bootstrap.emails_file and checks the bootstrap section (TDD-02 §8.1, TDD-08
// §3.1), for config check and serve. Without a path or an address, bootstrap is off: it returns
// nil and checks nothing more. A problem names a line, never what it holds.
func loadBootstrap(cfg *config.Config, registry *identifier.Registry) (*app.BootstrapOptions, []*config.Problem) {
	path := cfg.Bootstrap.EmailsFile
	if !path.IsSet() {
		return nil, nil
	}
	var emails []app.BootstrapEmail
	f, err := os.Open(path.Path())
	if err == nil {
		defer func() { _ = f.Close() }()
		emails, err = app.ParseBootstrapEmails(f, registry)
	}
	if err != nil {
		return nil, []*config.Problem{{Path: "bootstrap.emails_file", Message: err.Error()}}
	}
	if len(emails) == 0 {
		return nil, nil
	}
	roles := cfg.Bootstrap.Roles
	problem := func(format string, args ...any) (*app.BootstrapOptions, []*config.Problem) {
		return nil, []*config.Problem{{Path: "bootstrap.roles", Message: fmt.Sprintf(format, args...)}}
	}
	if len(roles) == 0 {
		return problem("required: bootstrap.emails_file names an address")
	}
	for _, r := range roles {
		if !slices.Contains(cfg.Roles.Catalog, r) {
			return problem("%q is not in roles.catalog", r)
		}
	}
	for _, c := range cfg.Clients {
		if c.LinkBaseURL != "" && !slices.ContainsFunc(roles, func(r string) bool { return !slices.Contains(c.AllowedRoles, r) }) {
			return &app.BootstrapOptions{Emails: emails, Roles: roles, ClientID: c.ID}, nil
		}
	}
	return problem("no client with a link_base_url allows all of %v", roles)
}

// newBootstrap builds the bootstrap job on PostgreSQL from what loadBootstrap returned.
func newBootstrap(p registrationParts, invitations *app.Invitations, o app.BootstrapOptions) (*app.Bootstrap, error) {
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	mac, err := crypto.NewMAC(p.keys.mac)
	if err != nil {
		return nil, err
	}
	return app.NewBootstrap(app.BootstrapDeps{
		Invitations: invitations, Store: postgres.NewBootstrap(p.db, bidx), Index: bidx,
		Logger: p.logger,
		RequestHash: func(method, escapedPath string, body []byte) ([]byte, error) {
			return idempotency.RequestHash(mac, method, escapedPath, body)
		},
	}, o)
}
