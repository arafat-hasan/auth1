package config

import "time"

// The lives of the rows that the retention rules protect, fixed in the design rather than
// configured: the long send window of L-7 (TDD-07 §5) and how long the relay keeps an unsent
// notice (TDD-06 §3.2).
const (
	sendWindow = time.Hour
	noticeLife = 24 * time.Hour
)

// The least that is accepted where no control reads the rows but what they hold is lost for good, so
// that a wrong unit (90s for 90 days) is refused.
const (
	leastDetails = 24 * time.Hour
	leastKeys    = time.Hour
)

// minimum is a lower bound on a retention, and what sets it.
type minimum struct {
	d   time.Duration
	why string
}

// retention refuses a retention of zero, and one that would delete rows something still reads
// (TDD-08 §3.1, TDD-01 §5), in every environment. A negative one is the range check's to report.
// revoked_sessions has no minimum: a shorter one only makes a device unknown sooner (TDD-07 §4).
func (v *validator) retention() {
	c := v.c
	sends := []minimum{{sendWindow, "the send window"}, {c.OTP.Cooldown, "otp.cooldown"}}
	for _, r := range []struct {
		path string
		got  time.Duration
		min  []minimum
	}{
		{"retention.expired_registrations", c.Retention.ExpiredRegistrations, sends},
		{"retention.closed_challenges", c.Retention.ClosedChallenges,
			append(sends[:2:2], minimum{c.RateLimits.ResetAccount.Window, "rate_limits.reset_account.window"})},
		{"retention.revoked_sessions", c.Retention.RevokedSessions, nil},
		{"retention.idempotency_keys", c.Retention.IdempotencyKeys, []minimum{{leastKeys, "the least time a key is kept"}}},
		{"retention.published_outbox", c.Retention.PublishedOutbox, []minimum{
			{noticeLife, "a notice's life"}, {c.Links.VerificationTTL, "links.verification_ttl"},
			{c.Links.ResetTTL, "links.reset_ttl"}, {c.Links.InvitationTTL, "links.invitation_ttl"}, {c.OTP.TTL, "otp.ttl"},
		}},
		{"retention.audit_client_details", c.Retention.AuditClientDetails, []minimum{{leastDetails, "the least time client details are kept"}}},
	} {
		if r.got == 0 {
			v.add(r.path, "must be above 0")
			continue
		}
		var most minimum
		for _, m := range r.min {
			if m.d > most.d {
				most = m
			}
		}
		if r.got > 0 && r.got < most.d {
			v.add(r.path, "%v is below %s, %v", r.got, most.why, most.d)
		}
	}
}
