package app

import (
	"errors"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// ErrStoreUnavailable is the failure of a store that has no database connection to give within
// database.acquire_timeout, or cannot begin or end a transaction (R-5, TDD-07 §7). Match it with
// errors.Is, wrapped or not. It is an UNAVAILABLE *domain.Error only to carry its retry time: it
// is a failure, never a refusal, so nothing audits it (refusal) and the problem writer logs it.
var ErrStoreUnavailable = &domain.Error{
	Code: domain.CodeUnavailable, Detail: "The service is temporarily unavailable.", RetryAfter: time.Second,
}

// ErrCommitUnknown is matched by the error of a transaction whose COMMIT was sent and not answered: its
// changes may have been made. Running it again blindly is not safe.
var ErrCommitUnknown = errors.New("the database did not confirm the commit: the change may have been made")

// refusal returns the domain error by which err refuses an operation, to be audited. It is nil for
// a failure: an err that holds none, and the server conditions ErrStoreUnavailable and
// ErrOverloaded, whose audit would wait for the same exhausted pool and record a decision nobody
// made.
func refusal(err error) *domain.Error {
	var de *domain.Error
	if errors.Is(err, ErrStoreUnavailable) || errors.Is(err, ErrOverloaded) || !errors.As(err, &de) {
		return nil
	}
	return de
}
