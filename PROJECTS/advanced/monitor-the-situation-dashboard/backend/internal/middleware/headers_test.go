/*
©AngelaMos | 2026
headers_test.go

Tests for what a browser may do with the answers of the backend

Tests:
  Only production pins HTTPS, for a year and without the subdomains, and only
    development allows scripts inside of a page
  Nothing is ever shown in a frame, or taken for another type than it says
  Only pages of the configured origins can read an answer, and only send the
    cookie if the configuration says so
  The question which requests they may send is answered without the route

Connects to:
  headers.go - the code under test
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

const (
	page         = "https://monitor.example.com"
	allowsOrigin = "Access-Control-Allow-Origin"
	allowsCookie = "Access-Control-Allow-Credentials"
	fromTheRoute = http.StatusTeapot
)

func ask(
	mw func(http.Handler) http.Handler,
	method, origin string,
) (status int, headers http.Header) {
	route := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(fromTheRoute)
	})
	r := httptest.NewRequest(method, "/", nil)
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	mw(route).ServeHTTP(w, r)
	return w.Code, w.Header()
}

func TestSecurityHeaders_AreStricterInProduction(t *testing.T) {
	for isProduction, want := range map[bool]struct{ https, scripts string }{
		true: {"max-age=31536000", "script-src 'self';"},
		false: {
			"", "script-src 'self' 'unsafe-inline' 'unsafe-eval';",
		},
	} {
		status, headers := ask(
			middleware.SecurityHeaders(isProduction), http.MethodGet, "")
		require.Equal(t, fromTheRoute, status)
		require.Equal(t,
			want.https, headers.Get("Strict-Transport-Security"))
		policy := headers.Get("Content-Security-Policy")
		require.Contains(t, policy, want.scripts)
		require.Contains(t, policy, "frame-ancestors 'none'")
		for name, value := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-XSS-Protection":       "1; mode=block",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
			"Permissions-Policy":     "geolocation=(), microphone=(), camera=()",
		} {
			require.Equal(t, value, headers.Get(name), name)
		}
	}
}

func TestCORS_OnlyTheConfiguredOriginsReadAnAnswer(t *testing.T) {
	allowed := []string{page, "http://localhost:3420"}
	for _, withCookies := range []bool{true, false} {
		cors := middleware.CORS(config.CORSConfig{
			AllowedOrigins: allowed, AllowCredentials: withCookies,
		})
		for _, origin := range allowed {
			status, headers := ask(cors, http.MethodGet, origin)
			require.Equal(t, fromTheRoute, status)
			require.Equal(t, origin, headers.Get(allowsOrigin))
			require.Equal(t, "Origin", headers.Get("Vary"))
			require.Equal(t,
				withCookies, headers.Get(allowsCookie) == "true")
		}

		for _, origin := range []string{
			"", "http://monitor.example.com", page + ".evil.example",
			"https://evil.example",
		} {
			status, headers := ask(cors, http.MethodGet, origin)
			require.Equal(t, fromTheRoute, status)
			require.NotContains(t, headers, allowsOrigin, origin)
			require.NotContains(t, headers, allowsCookie, origin)
		}
	}
}

func TestCORS_AnswersWhatAPageMaySend(t *testing.T) {
	status, headers := ask(middleware.CORS(config.CORSConfig{
		AllowedOrigins: []string{page},
		AllowedMethods: []string{http.MethodGet, http.MethodPut},
		AllowedHeaders: []string{"Authorization", "Content-Type"},
		MaxAge:         300,
	}), http.MethodOptions, page)
	require.Equal(t, http.StatusNoContent, status)
	require.Equal(t, page, headers.Get(allowsOrigin))
	require.Equal(t, "GET, PUT", headers.Get("Access-Control-Allow-Methods"))
	require.Equal(t, "Authorization, Content-Type",
		headers.Get("Access-Control-Allow-Headers"))
	require.Equal(t, "300", headers.Get("Access-Control-Max-Age"))
}
