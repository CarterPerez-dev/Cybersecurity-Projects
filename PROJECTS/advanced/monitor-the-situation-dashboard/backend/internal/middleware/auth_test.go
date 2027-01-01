/*
©AngelaMos | 2026
auth_test.go

Tests for who gets past the check of the access token and of the role

The type guard takes the place of the real check. It accepts every token as the
name of a user, unless it has a refusal.

Tests:
  A request needs a token in the form that the frontend sends, and the route
    then knows whose it is
  A refusal says what is wrong with the token, and a failure is no refusal
  Only an admin reaches a route for admins

Connects to:
  auth.go - the code under test
  verifier.go - is the TokenVerifier of the backend, with tests in auth
  headers_test.go - has the status fromTheRoute
*/

package middleware_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

type guard struct {
	role    string
	refusal error
}

func (g guard) VerifyAccessToken(
	_ context.Context,
	token string,
) (*middleware.AccessTokenClaims, error) {
	if g.refusal != nil {
		return nil, g.refusal
	}
	return &middleware.AccessTokenClaims{UserID: token, Role: g.role}, nil
}

func enter(
	t *testing.T,
	g guard,
	authorization string,
	inside ...func(http.Handler) http.Handler,
) *httptest.ResponseRecorder {
	t.Helper()
	var h http.Handler = http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "anna", middleware.GetUserID(r.Context()))
			require.Equal(t, "anna", middleware.GetClaims(r.Context()).UserID)
			w.WriteHeader(fromTheRoute)
		})
	for _, mw := range inside {
		h = mw(h)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", authorization)
	w := httptest.NewRecorder()
	middleware.Authenticator(g)(h).ServeHTTP(w, r)
	return w
}

func TestAuthenticator_NeedsATokenInTheHeader(t *testing.T) {
	for _, authorization := range []string{
		"Bearer anna", "bearer anna", "Bearer   anna ",
	} {
		require.Equal(t,
			fromTheRoute, enter(t, guard{}, authorization).Code, authorization)
	}
	for _, authorization := range []string{
		"", "anna", "Bearer", "Bearer ", "Basic anna", "Token anna",
	} {
		w := enter(t, guard{}, authorization)
		require.Equal(t, http.StatusUnauthorized, w.Code, authorization)
		require.Contains(t, w.Body.String(), `"UNAUTHORIZED"`, authorization)
	}
}

func TestAuthenticator_SaysWhyATokenIsRefused(t *testing.T) {
	const refused = http.StatusUnauthorized
	for reason, want := range map[error]struct {
		status int
		code   string
	}{
		core.ErrTokenExpired:     {refused, "TOKEN_EXPIRED"},
		core.ErrTokenRevoked:     {refused, "TOKEN_REVOKED"},
		core.ErrTokenInvalid:     {refused, "TOKEN_INVALID"},
		context.DeadlineExceeded: {http.StatusServiceUnavailable, "TIMEOUT"},
		errors.New("connection refused"): {
			http.StatusInternalServerError, "INTERNAL_ERROR",
		},
	} {
		w := enter(t,
			guard{refusal: fmt.Errorf("verify token: %w", reason)},
			"Bearer anna")
		require.Equal(t, want.status, w.Code, reason)
		require.Contains(t, w.Body.String(), `"code":"`+want.code+`"`)
		require.NotContains(t, w.Body.String(), "verify token")
	}
}

func TestRequireAdmin_LetsNobodyElseIn(t *testing.T) {
	for role, status := range map[string]int{
		"admin": fromTheRoute,
		"user":  http.StatusForbidden,
		"":      http.StatusUnauthorized,
	} {
		w := enter(t,
			guard{role: role}, "Bearer anna", middleware.RequireAdmin)
		require.Equal(t, status, w.Code, role)
	}
}
