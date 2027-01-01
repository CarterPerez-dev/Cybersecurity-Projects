/*
AngelaMos | 2026
response.go

Writes the JSON answers of the API, all in the same form

Every answer but NoContent says in success whether the request worked, and has
either data or an error with a code and a message. A list with pages also has
meta. InternalServerError logs the error, because the client does not see it.
If the client has sent text that Postgres cannot store, it gets a 400 instead.
If Postgres or Redis has not answered in time, it gets a 503. A 504 would not
get through, because Cloudflare replaces it with a page of its own.

Key exports:
  OK, Created, NoContent, Paginated - Answers to a request that worked
  BadRequest, NotFound, Unauthorized, Forbidden, InternalServerError - Failures
  JSONError - Answer to any error, with the status of its AppError
  Response, Error, Meta - The form of an answer

Connects to:
  errors.go - GetAppError() has the status, the code and the message
  storable.go - knows the error about text that cannot be stored
  deadline.go (middleware), redis.go - say how long an answer may take
  handler.go - every handler answers with it, except those of health and ws
  auth.go (middleware) - refuses requests without a valid token
*/

package core

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
)

type Response struct {
	Success bool   `json:"success"`
	Data    any    `json:"data,omitempty"`
	Error   *Error `json:"error,omitempty"`
	Meta    *Meta  `json:"meta,omitempty"`
}

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Meta struct {
	Page       int `json:"page"`
	PageSize   int `json:"page_size"`
	Total      int `json:"total"`
	TotalPages int `json:"total_pages"`
}

func JSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	response := Response{
		Success: status >= 200 && status < 300,
		Data:    data,
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode response", "error", err)
	}
}

func JSONWithMeta(w http.ResponseWriter, status int, data any, meta *Meta) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	response := Response{
		Success: true,
		Data:    data,
		Meta:    meta,
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode response", "error", err)
	}
}

func JSONError(w http.ResponseWriter, err error) {
	appErr := GetAppError(err)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(appErr.StatusCode)

	response := Response{
		Success: false,
		Error: &Error{
			Code:    appErr.Code,
			Message: appErr.Message,
		},
	}

	if encErr := json.NewEncoder(w).Encode(response); encErr != nil {
		slog.Error("failed to encode error response", "error", encErr)
	}
}

func Created(w http.ResponseWriter, data any) {
	JSON(w, http.StatusCreated, data)
}

func OK(w http.ResponseWriter, data any) {
	JSON(w, http.StatusOK, data)
}

func NoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

func BadRequest(w http.ResponseWriter, message string) {
	JSONError(w, ValidationError(message))
}

func NotFound(w http.ResponseWriter, resource string) {
	JSONError(w, NotFoundError(resource))
}

func Unauthorized(w http.ResponseWriter, message string) {
	JSONError(w, UnauthorizedError(message))
}

func Forbidden(w http.ResponseWriter, message string) {
	JSONError(w, ForbiddenError(message))
}

func InternalServerError(w http.ResponseWriter, err error) {
	if isUnstorable(err) {
		BadRequest(w, "text has characters that cannot be stored")
		return
	}
	slog.Error("internal server error", "error", err)
	if isTimeout(err) {
		JSONError(w, TimeoutError(err))
		return
	}
	JSONError(w, InternalError(err))
}

func isTimeout(err error) bool {
	var network net.Error
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &network) && network.Timeout()
}

func Paginated(w http.ResponseWriter, data any, page, pageSize, total int) {
	totalPages := (total + pageSize - 1) / pageSize
	JSONWithMeta(w, http.StatusOK, data, &Meta{
		Page:       page,
		PageSize:   pageSize,
		Total:      total,
		TotalPages: totalPages,
	})
}
