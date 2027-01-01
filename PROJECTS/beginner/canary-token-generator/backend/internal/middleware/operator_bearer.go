/*
©AngelaMos | 2026
operator_bearer.go

Lets only the operator into the admin API

Everybody else gets the 404 of a path that does not exist, so nobody can see
that there is an admin API. The scheme has to be spelled Bearer, and the token
is compared in constant time. If no token is configured, nobody gets in.

Connects to:
  main.go (canary) - puts it in front of the admin routes
  handler.go (admin) - has these routes, and no check of its own
  config.go - OperatorConfig has the token
*/

package middleware

import (
	"crypto/subtle"
	"net/http"
)

const bearerPrefix = "Bearer "

func OperatorBearer(token string) func(http.Handler) http.Handler {
	expected := []byte(token)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(expected) == 0 {
				http.NotFound(w, r)
				return
			}
			auth := r.Header.Get("Authorization")
			if len(auth) <= len(bearerPrefix) ||
				auth[:len(bearerPrefix)] != bearerPrefix {
				http.NotFound(w, r)
				return
			}
			supplied := []byte(auth[len(bearerPrefix):])
			if subtle.ConstantTimeCompare(supplied, expected) != 1 {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
