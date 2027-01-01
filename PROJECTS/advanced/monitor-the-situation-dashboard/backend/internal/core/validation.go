/*
AngelaMos | 2026
validation.go

Checks the body of a request, and tells the client what is wrong with it

There is one message for each field, joined with semicolons. A field is called
by its name in the JSON, such as current_password, because that is what the
client has sent.

Key exports:
  NewValidator - Checks the validate tags and knows the fields by those names
  FormatValidationError - Text about all fields that are not valid

Connects to:
  handler.go - uses both, in alerts, auth, notifications and user
  dto.go - has most of the tags, in auth, notifications and user
*/

package core

import (
	"errors"
	"reflect"
	"strings"

	"github.com/go-playground/validator/v10"
)

func NewValidator() *validator.Validate {
	v := validator.New(validator.WithRequiredStructEnabled())
	v.RegisterTagNameFunc(func(field reflect.StructField) string {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		return name
	})
	return v
}

func FormatValidationError(err error) string {
	var ve validator.ValidationErrors
	if errors.As(err, &ve) {
		messages := make([]string, 0, len(ve))
		for _, fe := range ve {
			messages = append(messages, formatFieldError(fe))
		}
		return strings.Join(messages, "; ")
	}
	return "validation failed"
}

func formatFieldError(fe validator.FieldError) string {
	switch fe.Tag() {
	case "required":
		return fe.Field() + " is required"
	case "email":
		return fe.Field() + " must be a valid email"
	case "url":
		return fe.Field() + " must be a valid URL"
	case "min":
		return fe.Field() + " must be at least " + fe.Param() + " characters"
	case "max":
		return fe.Field() + " must be at most " + fe.Param() + " characters"
	case "gte":
		return fe.Field() + " must be at least " + fe.Param()
	case "lte":
		return fe.Field() + " must be at most " + fe.Param()
	case "oneof":
		return fe.Field() + " must be one of: " + fe.Param()
	default:
		return fe.Field() + " is invalid"
	}
}
