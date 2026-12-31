package config

import (
	"testing"
	"time"
)

// TestValidateRetention checks the retention rules of TDD-08 §3.1: a value that would delete rows
// a control still reads is refused.
func TestValidateRetention(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	set := func(change func(c *Config)) func(*Config, string) { return func(c *Config, _ string) { change(c) } }
	runValidateCases(t, []validateCase{
		{name: "defaults", change: set(func(*Config) {})},
		{name: "every key zero", change: set(func(c *Config) { c.Retention = Retention{} }), want: []string{
			"retention.audit_client_details", "retention.closed_challenges", "retention.expired_registrations",
			"retention.idempotency_keys", "retention.published_outbox", "retention.revoked_sessions",
		}},
		{name: "negative", change: set(func(c *Config) { c.Retention.ClosedChallenges = -time.Hour }),
			want: []string{"retention.closed_challenges"}},
		{name: "below the send window", change: set(func(c *Config) {
			c.Retention.ExpiredRegistrations, c.Retention.ClosedChallenges = 59*time.Minute, 59*time.Minute
		}), want: []string{"retention.closed_challenges", "retention.expired_registrations"}},
		{name: "at the send window", change: set(func(c *Config) {
			c.Retention.ExpiredRegistrations, c.Retention.ClosedChallenges = time.Hour, time.Hour
		})},
		{name: "below the otp cooldown", change: set(func(c *Config) {
			c.OTP.Cooldown = 3 * time.Hour
			c.Retention.ExpiredRegistrations, c.Retention.ClosedChallenges = 2*time.Hour, 2*time.Hour
		}), want: []string{"retention.closed_challenges", "retention.expired_registrations"}},
		{name: "below the reset window", change: set(func(c *Config) {
			c.RateLimits.ResetAccount.Window = 2 * day
			c.Retention.ExpiredRegistrations, c.Retention.ClosedChallenges = day, day
		}), want: []string{"retention.closed_challenges"}},
		{name: "outbox below the invitation", change: set(func(c *Config) { c.Retention.PublishedOutbox = 71 * time.Hour }),
			want: []string{"retention.published_outbox"}},
		{name: "outbox at the invitation", change: set(func(c *Config) { c.Retention.PublishedOutbox = 72 * time.Hour })},
		{name: "outbox below a notice's life", change: set(func(c *Config) {
			c.Links.VerificationTTL, c.Links.InvitationTTL = time.Hour, time.Hour
			c.Retention.PublishedOutbox = 23 * time.Hour
		}), want: []string{"retention.published_outbox"}},
		{name: "outbox below the verification link", change: set(func(c *Config) { c.Links.VerificationTTL = 8 * day }),
			want: []string{"retention.published_outbox"}},
		{name: "outbox below the otp", change: set(func(c *Config) { c.OTP.TTL, c.Flows.PhoneChangeTTL = 8*day, 8*day }),
			want: []string{"otp.ttl", "retention.published_outbox"}},
		{name: "sessions below 90 days", change: set(func(c *Config) { c.Retention.RevokedSessions = 30 * day })},
		{name: "wrong units", change: set(func(c *Config) {
			c.Retention.AuditClientDetails, c.Retention.IdempotencyKeys = 90*time.Second, 24*time.Second
		}), want: []string{"retention.audit_client_details", "retention.idempotency_keys"}},
		{name: "at the least kept", change: set(func(c *Config) {
			c.Retention.AuditClientDetails, c.Retention.IdempotencyKeys = day, time.Hour
		})},
		{name: "in development too", change: set(func(c *Config) {
			c.App.Environment = EnvDevelopment
			c.Retention.ClosedChallenges = time.Minute
		}), want: []string{"retention.closed_challenges"}},
	})
}
