package gen

import (
	"context"
	"net/http"
	"reflect"
	"strings"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// oauthTokenOperation is the one operation requireFields leaves alone: its handler answers a missing
// parameter as RFC 6749 §5.2 does (TDD-05 §2).
const oauthTokenOperation = "IssueServiceToken"

// requireFields is the strict middleware answering VALIDATION_FAILED, with a required error for each
// field that the contract requires and the body does not have, before the operation's handler runs
// (SDD §10). The generated binding does not check them.
func requireFields(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
	if operationID == oauthTokenOperation {
		return f
	}
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		if body := reflect.ValueOf(request).FieldByName("Body"); body.IsValid() && !body.IsNil() {
			if fields := missingFields(body.Elem(), ""); len(fields) > 0 {
				return nil, &domain.Error{Code: domain.CodeValidationFailed, Detail: "The request is not valid.", Fields: fields}
			}
		}
		return f(ctx, w, r, request)
	}
}

// missingFields returns a required error for each required field of the generated struct v that has
// its zero value, named under prefix. oapi-codegen gives a required field no pointer and no
// omitempty. An empty string counts as missing, an empty list does not. A zero value of any other
// type could also have been sent, so TestRoutesRequiredFields fails when the contract requires one.
// It does not look into an optional field, a list, a map or a oneOf: TestRoutesRequiredFieldsReached
// fails when the contract requires a field there, but for a second factor, which its handlers check.
func missingFields(v reflect.Value, prefix string) []domain.FieldError {
	var out []domain.FieldError
	for i := range v.NumField() {
		field := v.Type().Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !field.IsExported() || field.Type.Kind() == reflect.Pointer || strings.Contains(options, "omitempty") {
			continue
		}
		switch value := v.Field(i); {
		case value.IsZero():
			out = append(out, domain.FieldError{Field: prefix + name, Code: domain.FieldRequired})
		case value.Kind() == reflect.Struct:
			out = append(out, missingFields(value, prefix+name+".")...)
		}
	}
	return out
}
