package idempotency

import (
	"fmt"

	"github.com/gowebpki/jcs"

	"github.com/arafat-hasan/auth1/internal/app"
)

// RequestHash returns mac's MAC of method ‖ 0x00 ‖ escapedPath ‖ 0x00 ‖ JCS(body), the request hash of
// TDD-05 §4. An empty body adds nothing after the second separator; any other body must be
// I-JSON, which RFC 8785 canonicalises: a duplicate member, invalid UTF-8 or trailing data is an
// error. escapedPath is the request path as sent, so a %00 in it stays three characters.
func RequestHash(mac app.RequestMAC, method, escapedPath string, body []byte) ([]byte, error) {
	request := []byte(method + "\x00" + escapedPath + "\x00")
	if len(body) > 0 {
		canonical, err := jcs.Transform(body)
		if err != nil {
			return nil, fmt.Errorf("canonicalise the body: %w", err)
		}
		request = append(request, canonical...)
	}
	return mac.Request(request), nil
}
