package handlers

import (
	"context"
	"regexp"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
)

// Directory is the directory (TDD-05 §5), app.Directory.
type Directory interface {
	BatchGet(ctx context.Context, c app.ServiceCaller, ids []uuid.UUID, includeDeleted bool) (app.DirectoryBatch, error)
	Search(ctx context.Context, c app.ServiceCaller, idType, value string, includeDeleted bool) ([]app.DirectoryRecord, error)
	List(ctx context.Context, c app.ServiceCaller, f app.ListFilter, cursor string, limit int) (app.DirectoryPage, error)
}

// WithDirectory returns a with d serving the directory operations. Without it they answer 501.
func (a *API) WithDirectory(d Directory) *API {
	a.directory = d
	return a
}

// The contract's bounds on the directory requests.
const (
	maxBatchIDs       = 100
	minSearchValue    = 3
	maxSearchValue    = 320
	defaultListLimit  = 20
	maxListLimit      = 100
	identifierTypeRE  = `^[a-z][a-z0-9_]{0,31}$`
	rolePatternRE     = `^[a-z][a-z0-9_]{0,49}$`
	invalidDirRequest = "The request is not a valid directory request."
)

var (
	identifierTypePattern = regexp.MustCompile(identifierTypeRE)
	rolePattern           = regexp.MustCompile(rolePatternRE)
)

// serviceCaller is the request's caller as the use cases take it; TOKEN_INVALID without one.
func serviceCaller(ctx context.Context) (app.ServiceCaller, error) {
	c, ok := caller.From(ctx)
	if !ok {
		// The caller middleware resolves every service operation; without it, answer nothing.
		return app.ServiceCaller{}, errNoCaller
	}
	return app.ServiceCaller{Kind: string(c.Kind), ID: c.ID, Scopes: c.Scopes, Actor: c.Actor}, nil
}

// invalid is VALIDATION_FAILED listing fields, or nil when there are none.
func invalid(fields []domain.FieldError) error {
	if len(fields) == 0 {
		return nil
	}
	return &domain.Error{Code: domain.CodeValidationFailed, Detail: invalidDirRequest, Fields: fields}
}

// BatchGetAccounts serves POST /v1/directory/accounts/batch-get. The caller middleware has
// already checked directory:read.
func (a *API) BatchGetAccounts(ctx context.Context, req gen.BatchGetAccountsRequestObject) (gen.BatchGetAccountsResponseObject, error) {
	if a.directory == nil {
		return a.Stub.BatchGetAccounts(ctx, req)
	}
	b := req.Body
	if b == nil {
		b = &gen.BatchGetRequest{}
	}
	var fields []domain.FieldError
	switch n := len(b.Ids); {
	case n == 0:
		fields = append(fields, domain.FieldError{Field: "ids", Code: domain.FieldRequired})
	case n > maxBatchIDs:
		fields = append(fields, domain.FieldError{Field: "ids", Code: domain.FieldNotAllowed})
	case hasRepeat(b.Ids):
		fields = append(fields, domain.FieldError{Field: "ids", Code: domain.FieldNotAllowed})
	}
	if err := invalid(fields); err != nil {
		return nil, err
	}
	c, err := serviceCaller(ctx)
	if err != nil {
		return nil, err
	}
	res, err := a.directory.BatchGet(ctx, c, b.Ids, deref(b.IncludeDeleted))
	if err != nil {
		return nil, err
	}
	notFound := res.NotFound
	if notFound == nil {
		notFound = []uuid.UUID{}
	}
	return gen.BatchGetAccounts200JSONResponse{Accounts: directoryAccounts(res.Accounts), NotFound: notFound}, nil
}

// SearchAccounts serves POST /v1/directory/accounts/search.
func (a *API) SearchAccounts(ctx context.Context, req gen.SearchAccountsRequestObject) (gen.SearchAccountsResponseObject, error) {
	if a.directory == nil {
		return a.Stub.SearchAccounts(ctx, req)
	}
	b := req.Body
	if b == nil {
		b = &gen.SearchRequest{}
	}
	var fields []domain.FieldError
	if !identifierTypePattern.MatchString(b.Identifier.Type) {
		fields = append(fields, domain.FieldError{Field: "identifier.type", Code: domain.FieldNotAllowed})
	}
	if n := utf8.RuneCountInString(b.Identifier.Value); n < minSearchValue || n > maxSearchValue {
		fields = append(fields, domain.FieldError{Field: "identifier.value", Code: domain.FieldNotAllowed})
	}
	if err := invalid(fields); err != nil {
		return nil, err
	}
	c, err := serviceCaller(ctx)
	if err != nil {
		return nil, err
	}
	recs, err := a.directory.Search(ctx, c, b.Identifier.Type, b.Identifier.Value, deref(b.IncludeDeleted))
	if err != nil {
		return nil, err
	}
	return gen.SearchAccounts200JSONResponse{Accounts: directoryAccounts(recs)}, nil
}

// ListAccounts serves POST /v1/directory/accounts/list.
func (a *API) ListAccounts(ctx context.Context, req gen.ListAccountsRequestObject) (gen.ListAccountsResponseObject, error) {
	if a.directory == nil {
		return a.Stub.ListAccounts(ctx, req)
	}
	b := req.Body
	if b == nil {
		b = &gen.ListRequest{}
	}
	var fields []domain.FieldError
	f := app.ListFilter{CreatedFrom: b.CreatedFrom, CreatedTo: b.CreatedTo, IncludeDeleted: deref(b.IncludeDeleted)}
	for _, s := range deref(b.Statuses) {
		st, err := account.ParseStatus(string(s))
		if err != nil {
			fields = append(fields, domain.FieldError{Field: "statuses", Code: domain.FieldUnknown})
			break
		}
		f.Statuses = append(f.Statuses, st)
	}
	for _, r := range deref(b.Roles) {
		if !rolePattern.MatchString(r) {
			fields = append(fields, domain.FieldError{Field: "roles", Code: domain.FieldNotAllowed})
			break
		}
		f.Roles = append(f.Roles, r)
	}
	if f.CreatedFrom != nil && f.CreatedTo != nil && f.CreatedTo.Before(*f.CreatedFrom) {
		fields = append(fields, domain.FieldError{Field: "created_to", Code: domain.FieldNotAllowed})
	}
	limit := defaultListLimit
	if b.Limit != nil {
		limit = *b.Limit
		if limit < 1 || limit > maxListLimit {
			fields = append(fields, domain.FieldError{Field: "limit", Code: domain.FieldNotAllowed})
		}
	}
	if err := invalid(fields); err != nil {
		return nil, err
	}
	c, err := serviceCaller(ctx)
	if err != nil {
		return nil, err
	}
	page, err := a.directory.List(ctx, c, f, deref(b.Cursor), limit)
	if err != nil {
		return nil, err
	}
	out := gen.ListAccounts200JSONResponse{Accounts: directoryAccounts(page.Accounts)}
	if page.NextCursor != "" {
		out.NextCursor = &page.NextCursor
	}
	return out, nil
}

// hasRepeat reports whether ids holds an id twice.
func hasRepeat(ids []uuid.UUID) bool {
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			return true
		}
		seen[id] = true
	}
	return false
}

// deref is *p, or the zero value for nil.
func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// directoryAccounts maps records to the contract's DirectoryAccount: identifiers are present only
// when the record carries them, that is, only for callers with directory:read:identifiers.
func directoryAccounts(recs []app.DirectoryRecord) []gen.DirectoryAccount {
	out := make([]gen.DirectoryAccount, 0, len(recs))
	for _, r := range recs {
		roles := r.Roles
		if roles == nil {
			roles = []string{}
		}
		acc := gen.DirectoryAccount{
			AccountId: r.ID, DisplayName: r.DisplayName, Status: gen.AccountStatus(r.Status), StatusUntil: r.StatusUntil,
			Roles: roles, Locale: r.Locale, MfaEnrolled: r.MFAEnrolled, CreatedAt: r.CreatedAt, Version: int(r.Version),
		}
		if r.StatusReason != "" {
			acc.StatusReason = &r.StatusReason
		}
		if r.Identifiers != nil {
			ids := make([]gen.Identifier, 0, len(r.Identifiers))
			for _, i := range r.Identifiers {
				ids = append(ids, gen.Identifier{Type: i.Type, Value: &i.Value, Verified: i.VerifiedAt != nil, VerifiedAt: i.VerifiedAt})
			}
			acc.Identifiers = &ids
		}
		out = append(out, acc)
	}
	return out
}
