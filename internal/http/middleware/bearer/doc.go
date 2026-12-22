// Package bearer authenticates the person behind auth1's bearer operations (TDD-04 §1): it
// validates the access token with tokens.Validator, checks that the token's session is live and
// its account not deleted, refuses a restricted session's token on every operation the contract
// does not mark x-auth1-restricted, and keeps the Principal in the request context for handlers
// (From). Nothing from the token is logged (G-6).
package bearer
