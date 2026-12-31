/*
©AngelaMos | 2026
headers.go

Security headers for all answers of the backend, and CORS for the API

The backend answers with data and pictures, so its policy lets an answer load
nothing at all. Only inline styles are allowed, because a browser that opens a
picture builds a page around it with some. The page of a slowredirect token has
a policy of its own, and the pages of the frontend get theirs from nginx. In
production there is HSTS as well. CORS answers every OPTIONS request by itself,
but only allows the origins that are in config.yaml.

Key exports:
  SecurityHeaders - Adds the headers to every answer
  CORS - Lets pages of the allowed origins call the API

Connects to:
  main.go (canary) - mounts SecurityHeaders everywhere, and CORS below /api
  config.go - CORSConfig has the origins, methods and headers
  prod.nginx - has the headers for the pages
  generator.go (slowredirect) - replaces the policy for its page
*/

package middleware

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
)

const loadNothing = "default-src 'none'; style-src 'unsafe-inline'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func SecurityHeaders(isProduction bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()

			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("X-XSS-Protection", "1; mode=block")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set(
				"Permissions-Policy",
				"geolocation=(), microphone=(), camera=()",
			)

			if isProduction {
				h.Set(
					"Strict-Transport-Security",
					"max-age=31536000; includeSubDomains; preload",
				)
			}

			h.Set("Content-Security-Policy", loadNothing)

			next.ServeHTTP(w, r)
		})
	}
}

func CORS(cfg config.CORSConfig) func(http.Handler) http.Handler {
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, origin := range cfg.AllowedOrigins {
		allowedOrigins[origin] = struct{}{}
	}

	methodsStr := strings.Join(cfg.AllowedMethods, ", ")
	headersStr := strings.Join(cfg.AllowedHeaders, ", ")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			if origin != "" {
				if _, ok := allowedOrigins[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")

					if cfg.AllowCredentials {
						w.Header().
							Set("Access-Control-Allow-Credentials", "true")
					}
				}
			}

			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", methodsStr)
				w.Header().Set("Access-Control-Allow-Headers", headersStr)

				if cfg.MaxAge > 0 {
					w.Header().
						Set("Access-Control-Max-Age", strconv.Itoa(cfg.MaxAge))
				}

				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
