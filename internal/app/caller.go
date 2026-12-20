package app

import "slices"

// ServiceCaller is the backend service a service operation comes from (TDD-05 §3, §7), as the
// caller middleware resolved it. Handlers copy it into a command; use cases never read headers.
type ServiceCaller struct {
	// Kind is how it authenticated: "workload" or "client".
	Kind string
	// ID is the workload identity or the client id, exactly as configured.
	ID string
	// Scopes are the scopes the caller holds.
	Scopes []string
	// Actor is the request's Auth1-Actor, verbatim; "" without one. Information only, never an
	// authorisation input (SDD D-13).
	Actor string
}

// Has reports whether the caller holds scope, compared exactly.
func (c ServiceCaller) Has(scope string) bool {
	return scope != "" && slices.Contains(c.Scopes, scope)
}
