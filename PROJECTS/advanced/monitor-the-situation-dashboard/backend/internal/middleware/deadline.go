/*
©AngelaMos | 2026
deadline.go

Middleware that decides how long the work on a request goes on

The limit is in the context of the request, and so in every query, in every call
to another service and in the wait for a password hash. If Postgres hangs, a
query ends at the deadline with an error, and the client gets a 503 instead of
waiting. A WebSocket stays open, so it must not have a deadline. The work also
ends when the client leaves, except where half of it would do harm.

Key exports:
  Deadline - Ends the work after a certain time
  RunToEnd - Goes on without the client, but not beyond the deadline

Connects to:
  response.go (core) - InternalServerError() makes the 503
  security.go (core) - argonKey() makes a request wait for its turn
  config.go - ServerConfig has the limit
  main.go - puts Deadline in front of all routes that need Postgres or Redis
  handler.go (notifications) - uses RunToEnd to change a Telegram bot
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

func RunToEnd(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithoutCancel(r.Context())
		if deadline, isLimited := r.Context().Deadline(); isLimited {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
