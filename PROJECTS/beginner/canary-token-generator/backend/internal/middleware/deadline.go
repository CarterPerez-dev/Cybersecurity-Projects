/*
©AngelaMos | 2026
deadline.go

Limits how long a request to the API may take

The limit is in the context of the request, and so in everything that a handler
asks for: every query, the check at Cloudflare, the lookup of a webhook's host.
If Postgres hangs, the query fails at the deadline and gives its connection
back, and the handler answers 503. The trigger routes don't have this limit,
because a hit must not depend on it. They have one of their own.

Key exports:
  Deadline - The middleware

Connects to:
  main.go (canary) - puts it in front of all routes below /api
  config.go - has the limit, which is server.request_timeout
  database.go - CanWorkLater() recognizes the error that it causes
  handler.go (token) - outliveClient() is the limit for a hit
*/

package middleware

import (
	"context"
	"net/http"
	"time"
)

func Deadline(limit time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), limit)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
