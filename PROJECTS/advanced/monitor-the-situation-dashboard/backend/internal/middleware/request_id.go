/*
AngelaMos | 2026
request_id.go

Middleware that gives every request an ID

It takes the ID from the header X-Request-ID, or makes a new one if there is
none. The answer has the same header, so a request can be found in the log.

Key exports:
  RequestID - The middleware
  GetRequestID - Reads the ID from the context

Connects to:
  logging.go - writes the ID into the log
  auth.go - its keys for the context are of the type contextKey, too
  main.go - puts it in front of all routes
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
