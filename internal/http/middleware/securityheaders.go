package middleware

import "net/http"

// contentSecurityPolicy lets a browser that is made to render an answer load, run and frame
// nothing: auth1 answers JSON and no pages.
const contentSecurityPolicy = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

// SecurityHeaders sets the response headers of TDD-04 §4.3 on every answer. Cache-Control is a
// default, which an answer that may be cached replaces. Strict-Transport-Security is not among
// them: auth1 serves plain HTTP behind the proxy that ends TLS, and the header speaks for the whole
// host, so the proxy sets it (TDD-08 §8).
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
