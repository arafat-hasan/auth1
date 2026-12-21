// Package browser protects the browser routes (TDD-04 §4.2): CORS for the configured origins and
// the Origin and Content-Type rules for state-changing requests, refusing with
// ORIGIN_NOT_ALLOWED or VALIDATION_FAILED; it keeps the refresh cookie (TDD-04 §4.1) in the
// request context for the handler (RefreshCookie). Nothing logs a cookie (G-6).
package browser
