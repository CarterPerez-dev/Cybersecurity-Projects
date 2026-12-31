/*
©AngelaMos | 2026
request_id.go

Gives every request an ID, for the log and for the answer

If the client sends an X-Request-ID, it is used as it is, so an ID does not have
to be unique. Otherwise it is a new UUID.

Key exports:
  RequestID - The middleware
  GetRequestID, RequestIDKey - Read the ID from the context
  RequestIDHeader - Name of the header

Connects to:
  main.go (canary) - mounts it
  logging.go, recovery.go - put the ID into the log
*/

package middleware

import (
	"context"
	"net/http"

	"github.com/google/uuid"
)

type contextKey string

const RequestIDKey contextKey = "request_id"

const RequestIDHeader = "X-Request-ID"

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get(RequestIDHeader)

		if requestID == "" {
			requestID = uuid.New().String()
		}

		ctx := context.WithValue(r.Context(), RequestIDKey, requestID)

		w.Header().Set(RequestIDHeader, requestID)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func GetRequestID(ctx context.Context) string {
	if id, ok := ctx.Value(RequestIDKey).(string); ok {
		return id
	}
	return ""
}
