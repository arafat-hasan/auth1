package handlers

import (
	"go.opentelemetry.io/otel/metric"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

var _ gen.StrictServerInterface = (*API)(nil)

// API implements the operations of api/openapi.yaml on the generated strict server. Operations
// without a handler yet answer 501 through gen.Stub. Mount it with gen.Routes.
type API struct {
	gen.Stub

	keys         app.PublicKeys
	metadata     gen.ServerMetadata
	registration Registration
	signIn       SignIn
	enrolment    Enrolment // nil: forced enrolment answers 501
	basePath     string    // http.base_path, for the refresh cookie's path

	clientCredentials ClientCredentials // nil: client credentials are off

	resolver         Resolver // nil: the resolver hook answers 501
	resolverRequests metric.Int64Counter

	recovery Recovery // nil: the password reset operations answer 501

	directory  Directory  // nil: the directory operations answer 501
	refresh    Refresh    // nil: refresh answers 501
	me         Me         // nil: GET /v1/me and GET /v1/me/sessions answer 501
	mySessions MySessions // nil: DELETE /v1/me/sessions[/{id}] answer 501

	passwordChange PasswordChange // nil: POST /v1/me/password answers 501
	myTOTP         MyTOTP         // nil: the TOTP and recovery-code operations of /v1/me answer 501

	identifierChange IdentifierChange // nil: the email and phone change operations answer 501

	accountControl AccountControl  // nil: the account control operations answer 501
	supportChange  SupportChange   // nil: the support identifier change answers 501
	invitations    Invitations     // nil: the invitation operations answer 501
	problems       *problem.Writer // renders the refusals of the service writes

	introspection  Introspection // nil: introspection answers 501
	introspections metric.Int64Counter
}

// NewAPI returns the API serving keys as the JWKS, the metadata m describes, the registration
// steps of reg and the sign-in of signIn; a nil reg or signIn leaves its operations answering 501.
func NewAPI(keys app.PublicKeys, m MetadataOptions, reg Registration, signIn SignIn) (*API, error) {
	md, err := serverMetadata(m)
	if err != nil {
		return nil, err
	}
	return &API{keys: keys, metadata: md, registration: reg, signIn: signIn, basePath: m.BasePath}, nil
}
