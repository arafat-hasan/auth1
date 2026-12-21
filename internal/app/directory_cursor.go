package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// ListFilter is the filter set of a directory list (TDD-05 §5). Statuses and Roles each match any
// of their values; the filters combine with AND. Deleted accounts are listed only with
// IncludeDeleted, whatever Statuses says (SDD D-14).
type ListFilter struct {
	Statuses []account.Status
	Roles    []string
	// CreatedFrom is inclusive and CreatedTo exclusive; nil leaves that end open.
	CreatedFrom    *time.Time
	CreatedTo      *time.Time
	IncludeDeleted bool
}

// filterHashDomain separates the filter hash from any other SHA-256 input, and versions it.
const filterHashDomain = "auth1|directory.list|v1"

// Hash is the SHA-256 of the filter's canonical form: statuses and roles sorted and without
// repeats, times in UTC as RFC 3339 to the nanosecond, so filters that differ only in the order or
// repeats of their sets, or in the time zone of their times, hash the same. Filters written
// differently that happen to select the same accounts (no statuses and every status, say) do not.
// Each part is length-prefixed, so no value can pass for another field's.
func (f ListFilter) Hash() [32]byte {
	statuses := make([]string, 0, len(f.Statuses))
	for _, s := range f.Statuses {
		statuses = append(statuses, string(s))
	}
	var b strings.Builder
	b.WriteString(filterHashDomain)
	writeSet(&b, "statuses", statuses)
	writeSet(&b, "roles", f.Roles)
	writePart(&b, "created_from", canonicalTime(f.CreatedFrom))
	writePart(&b, "created_to", canonicalTime(f.CreatedTo))
	writePart(&b, "include_deleted", strconv.FormatBool(f.IncludeDeleted))
	return sha256.Sum256([]byte(b.String()))
}

// writeSet writes the sorted, de-duplicated values as one part.
func writeSet(b *strings.Builder, name string, values []string) {
	sorted := slices.Compact(slices.Sorted(slices.Values(values)))
	writePart(b, name, strconv.Itoa(len(sorted)))
	for _, v := range sorted {
		writePart(b, name, v)
	}
}

// writePart writes "|<name>|<len(value)>|<value>".
func writePart(b *strings.Builder, name, value string) {
	b.WriteString("|" + name + "|" + strconv.Itoa(len(value)) + "|" + value)
}

// canonicalTime is t in UTC, RFC 3339 to the nanosecond (trailing zeros dropped), or "" for nil.
func canonicalTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// cursorBody is a list cursor's content (TDD-05 §5): the last id of the page and the hash of the
// filters it was issued for.
type cursorBody struct {
	LastID     string `json:"last_id"`
	FilterHash string `json:"filter_hash"`
}

// EncodeCursor returns the opaque cursor after last for the filter f: unpadded base64url of the
// JSON {last_id, filter_hash}.
func EncodeCursor(last uuid.UUID, f ListFilter) string {
	h := f.Hash()
	body, err := json.Marshal(cursorBody{LastID: last.String(), FilterHash: base64.RawURLEncoding.EncodeToString(h[:])})
	if err != nil {
		panic("app: marshal cursor: " + err.Error()) // two strings always marshal
	}
	return base64.RawURLEncoding.EncodeToString(body)
}

// errCursor refuses a cursor that is malformed or was not issued for these filters. The cursor
// carries no MAC: a caller can build one for any last_id, which only moves where the page starts,
// as created_from already can.
var errCursor = &domain.Error{
	Code:   domain.CodeValidationFailed,
	Detail: "The cursor is not valid for these filters.",
	Fields: []domain.FieldError{{Field: "cursor", Code: domain.FieldNotAllowed}},
}

// DecodeCursor returns the last id of the cursor s issued for the filter f. A cursor that does not
// decode, names no account id, or was not issued for exactly f is VALIDATION_FAILED on "cursor":
// s must be the very string EncodeCursor returns, so no other spelling of a cursor passes.
func DecodeCursor(s string, f ListFilter) (uuid.UUID, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || s == "" {
		return uuid.Nil, errCursor
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var body cursorBody
	if err := dec.Decode(&body); err != nil || dec.More() {
		return uuid.Nil, errCursor
	}
	last, err := uuid.Parse(body.LastID)
	if err != nil || last == uuid.Nil {
		return uuid.Nil, errCursor
	}
	if EncodeCursor(last, f) != s {
		return uuid.Nil, errCursor
	}
	return last, nil
}
