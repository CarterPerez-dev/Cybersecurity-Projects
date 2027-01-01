/*
AngelaMos | 2026
headers.go

Middleware for the security headers and for CORS

SecurityHeaders tells the browser what it may do with an answer. Only production
pins HTTPS, and only there scripts may not be inline. CORS lets the origins in
the configuration read the answers, and answers every OPTIONS request itself.

Key exports:
  SecurityHeaders - Sets the headers, stricter ones in production
  CORS - Allows the configured origins

Connects to:
  config.go - CORSConfig has the origins, the methods and the headers
  main.go - puts both in front of all routes
*/

package middleware

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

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
				h.Set("Strict-Transport-Security", "max-age=31536000")
			}

			h.Set("Content-Security-Policy", buildCSP(isProduction))

			next.ServeHTTP(w, r)
		})
	}
}

func buildCSP(isProduction bool) string {
	directives := []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: https:",
		"font-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	}

	if !isProduction {
		directives[1] = "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
	}

	return strings.Join(directives, "; ")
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
