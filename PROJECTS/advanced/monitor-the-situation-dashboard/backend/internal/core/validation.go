/*
AngelaMos | 2026
validation.go

Turns the errors of the validator into text for the client

There is one message for each field, joined with semicolons. A field is called
by its name in the Go struct in lower case, such as currentpassword, and not by
its name in the JSON, current_password.

Key exports:
  FormatValidationError - Text about all fields that are not valid
  FormatFieldError - Text about one of them

Connects to:
  handler.go - answers with it, in alerts, auth, notifications and user
*/

package core

import (
	"errors"
	"strings"

	"github.com/go-playground/validator/v10"
)

func FormatValidationError(err error) string {
	var ve validator.ValidationErrors
	if errors.As(err, &ve) {
		messages := make([]string, 0, len(ve))
		for _, fe := range ve {
			messages = append(messages, FormatFieldError(fe))
		}
		return strings.Join(messages, "; ")
	}
	return "validation failed"
}

func FormatFieldError(fe validator.FieldError) string {
	field := strings.ToLower(fe.Field())

	switch fe.Tag() {
	case "required":
		return field + " is required"
	case "email":
		return field + " must be a valid email"
	case "min":
		return field + " must be at least " + fe.Param() + " characters"
	case "max":
		return field + " must be at most " + fe.Param() + " characters"
	case "oneof":
		return field + " must be one of: " + fe.Param()
	default:
		return field + " is invalid"
	}
}
