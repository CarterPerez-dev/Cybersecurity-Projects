/*
©AngelaMos | 2026
validation.go

Turns the errors of the validator into text for the client

A field that fails gets a phrase such as "memo must be at most 256 characters".
Nothing calls these functions yet. The API only says that the validation has
failed, in handler.go of the token package.

Key exports:
  FormatValidationError - One text for all fields that failed
  FormatFieldError - The phrase for a single field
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
