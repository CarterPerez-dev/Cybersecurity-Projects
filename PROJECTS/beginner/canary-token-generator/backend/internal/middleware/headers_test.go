/*
©AngelaMos | 2026
headers_test.go

Tests for the security headers and for CORS

Tests:
  An answer may load nothing, and no other page may show it in a frame
  HSTS is only sent in production
  A handler can replace the policy with its own
  Only pages of an allowed origin may read an answer
  A preflight is answered with what is allowed, and goes no further

Connects to:
  headers.go - the code under test
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

const allowedOrigin = "https://canary.example.com"

func answerThrough(
	wrap func(http.Handler) http.Handler,
	handle http.HandlerFunc,
	r *http.Request,
) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	wrap(handle).ServeHTTP(w, r)
	return w
}

func teapot(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusTeapot)
}

func TestSecurityHeaders_LetAnAnswerDoNothing(t *testing.T) {
	for _, isProduction := range []bool{true, false} {
		w := answerThrough(
			middleware.SecurityHeaders(isProduction),
			teapot,
			httptest.NewRequest(http.MethodGet, "/", nil),
		)

		require.Equal(t, http.StatusTeapot, w.Code)
		for name, value := range map[string]string{
			"Content-Security-Policy": "default-src 'none'; " +
				"style-src 'unsafe-inline'; base-uri 'none'; " +
				"form-action 'none'; frame-ancestors 'none'",
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
			"Permissions-Policy":     "geolocation=(), microphone=(), camera=()",
		} {
			require.Equal(t, value, w.Header().Get(name))
		}
		require.Equal(
			t,
			isProduction,
			w.Header().Get("Strict-Transport-Security") != "",
			"on localhost it would lock a browser out of http for a year",
		)
	}
}

func TestSecurityHeaders_LeaveRoomForAPolicyOfItsOwn(t *testing.T) {
	const own = "default-src 'none'; script-src 'unsafe-inline'"
	w := answerThrough(
		middleware.SecurityHeaders(true),
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Security-Policy", own)
		},
		httptest.NewRequest(http.MethodGet, "/", nil),
	)

	require.Equal(
		t, []string{own}, w.Header().Values("Content-Security-Policy"),
	)
}

func corsFor(credentials bool) func(http.Handler) http.Handler {
	return middleware.CORS(config.CORSConfig{
		AllowedOrigins:   []string{allowedOrigin},
		AllowedMethods:   []string{http.MethodGet, http.MethodDelete},
		AllowedHeaders:   []string{"Content-Type", "X-Request-ID"},
		AllowCredentials: credentials,
		MaxAge:           300,
	})
}

func from(origin, method string) *http.Request {
	r := httptest.NewRequest(method, "/api/tokens/types", nil)
	r.Header.Set("Origin", origin)
	return r
}

func TestCORS_LetsOnlyAllowedOriginsReadAnAnswer(t *testing.T) {
	for origin, granted := range map[string]string{
		allowedOrigin:                       allowedOrigin,
		"https://evil.example.com":          "",
		"https://canary.example.com.evil.x": "",
		"null":                              "",
	} {
		t.Run(origin, func(t *testing.T) {
			w := answerThrough(
				corsFor(true), teapot, from(origin, http.MethodGet),
			)

			require.Equal(t, http.StatusTeapot, w.Code)
			require.Equal(
				t, granted, w.Header().Get("Access-Control-Allow-Origin"),
			)
			require.Equal(
				t,
				granted != "",
				w.Header().Get("Access-Control-Allow-Credentials") == "true",
			)
		})
	}

	w := answerThrough(
		corsFor(false), teapot, from(allowedOrigin, http.MethodGet),
	)
	require.Empty(t, w.Header().Get("Access-Control-Allow-Credentials"))
}

func TestCORS_AnswersAPreflightByItself(t *testing.T) {
	w := answerThrough(
		corsFor(true), teapot, from(allowedOrigin, http.MethodOptions),
	)

	require.Equal(t, http.StatusNoContent, w.Code)
	for name, value := range map[string]string{
		"Access-Control-Allow-Origin":  allowedOrigin,
		"Access-Control-Allow-Methods": "GET, DELETE",
		"Access-Control-Allow-Headers": "Content-Type, X-Request-ID",
		"Access-Control-Max-Age":       "300",
		"Vary":                         "Origin",
	} {
		require.Equal(t, value, w.Header().Get(name))
	}
}
