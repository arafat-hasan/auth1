package app

import (
	"maps"
	"slices"
)

// ClientOrigins are the configured clients' own origins, by client id (clients[].origins). The
// browser middleware admits an Origin in the union of every client's; a use case that knows the
// client, from the body or from a flow, checks it against that client's own (TDD-04 §4.2).
type ClientOrigins map[string][]string

// clone returns a deep copy of o.
func (o ClientOrigins) clone() ClientOrigins {
	out := maps.Clone(o)
	for id, origins := range out {
		out[id] = slices.Clone(origins)
	}
	return out
}

// Check returns ORIGIN_NOT_ALLOWED when origin, the request's Origin header, is present and not
// exactly one of clientID's origins; nil when it is absent (a native call) or allowed. A client
// with no origins, or one not configured, admits no Origin.
func (o ClientOrigins) Check(clientID, origin string) error {
	if origin == "" || slices.Contains(o[clientID], origin) {
		return nil
	}
	return originNotAllowed()
}
