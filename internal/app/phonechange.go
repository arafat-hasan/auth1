package app

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// PhoneCode is the code sent to the new number of a phone change
// (POST /v1/me/phone-changes/{flowId}/verify). It formats and logs as its flow only.
type PhoneCode struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Code   flow.Secret
	Meta   RequestMeta
}

// String describes the command by its flow.
func (c PhoneCode) String() string { return fmt.Sprintf("PhoneCode{flow: %s}", c.FlowID) }

// GoString is String.
func (c PhoneCode) GoString() string { return c.String() }

// Format writes String for every verb.
func (c PhoneCode) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c PhoneCode) LogValue() slog.Value { return slog.StringValue(c.String()) }

// PhoneResend asks for a phone change's code again
// (POST /v1/me/phone-changes/{flowId}/resend). It formats and logs as its flow only.
type PhoneResend struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Meta   RequestMeta
}

// String describes the command by its flow.
func (c PhoneResend) String() string { return fmt.Sprintf("PhoneResend{flow: %s}", c.FlowID) }

// GoString is String.
func (c PhoneResend) GoString() string { return c.String() }

// Format writes String for every verb.
func (c PhoneResend) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c PhoneResend) LogValue() slog.Value { return slog.StringValue(c.String()) }
