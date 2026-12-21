package main

import (
	"fmt"
	"net/http"
	"testing"
)

// TestClientOriginAPI: the browser middleware admits an Origin that is some client's, and the use
// case that knows the client refuses it unless it is that client's own (TDD-04 §4.2), whether the
// client comes from the body or from the flow. secure's origin is allowed, but not web's.
func TestClientOriginAPI(t *testing.T) {
	s := startSignInServer(t)
	const email = "origin@example.org"
	start := `{"client_id":"web","display_name":"Someone","locale":"en","identifiers":{"email":"` + email +
		`"},"password":"` + regPassword + `"}`
	s.postFrom(t, secureOrigin, "/v1/registrations", start).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")

	flowID, handle, _ := s.registerOn(t, "web", email) // without Origin, as a native caller
	complete := `{"handle":"` + handle + `"}`
	refused := s.postFrom(t, secureOrigin, "/v1/registrations/"+flowID+"/complete", complete)
	refused.want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	if got := refused.header.Get("Access-Control-Allow-Origin"); got != secureOrigin {
		t.Errorf("Access-Control-Allow-Origin %q; want the refusal readable by %s", got, secureOrigin)
	}
	s.postFrom(t, webOrigin, "/v1/registrations/"+flowID+"/complete", complete).want(t, http.StatusOK, "")

	signIn := fmt.Sprintf(`{"client_id":"web","identifier":{"type":"email","value":%q},"password":%q}`, email, regPassword)
	s.postFrom(t, secureOrigin, "/v1/sessions", signIn).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	s.postFrom(t, webOrigin, "/v1/sessions", signIn).want(t, http.StatusOK, "")

	reset := fmt.Sprintf(`{"client_id":"web","value":%q}`, email)
	s.postFrom(t, secureOrigin, "/v1/password-resets", reset).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	s.postFrom(t, webOrigin, "/v1/password-resets", reset).want(t, http.StatusAccepted, "")
}
