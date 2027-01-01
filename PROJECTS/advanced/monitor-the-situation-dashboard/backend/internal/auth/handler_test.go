/*
©AngelaMos | 2026
handler_test.go

Tests for the routes of sessions and accounts, from the request to the database

The requests go through the real handlers, services and token checks of auth
and user, to a Postgres and a Redis in containers.

Tests:
  The refresh token is in an HttpOnly cookie and never in a body
  A logout ends the session, for the access token as well as for the cookie
  A Redis that fails is answered with 500, not taken for an invalid token
  A new role applies to a token that is already in use
  A wrong current password is answered with 403
  Deleting an account removes what it owns and frees its email address
  The list of accounts corrects page numbers that are out of range

Connects to:
  handler.go, service.go, verifier.go - the code under test, in auth and user
  service_test.go - has newJWT()
  testdb.go - starts Postgres and Redis
*/

package auth_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const (
	testEmail    = "user@example.com"
	registerPath = "/auth/register"
	loginPath    = "/auth/login"
	refreshPath  = "/auth/refresh"
	logoutPath   = "/auth/logout"
	mePath       = "/auth/me"
	accountPath  = "/users/me"
	usersPath    = "/admin/users"
)

type session struct {
	api         http.Handler
	db          *sqlx.DB
	redis       *redis.Client
	users       *user.Service
	userID      string
	accessToken string
	cookie      *http.Cookie
}

func newSession(t *testing.T) *session {
	t.Helper()
	db, rdb := testdb.New(t), testdb.Redis(t)
	tokens := newJWT(t)
	users := user.NewService(user.NewRepository(db))
	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo:         auth.NewRepository(db),
		JWT:          tokens,
		UserProvider: users,
		Redis:        rdb,
	})
	authenticator := middleware.Authenticator(
		auth.NewVerifier(tokens, service, users))

	r := chi.NewRouter()
	auth.NewHandlerWithConfig(auth.HandlerConfig{Service: service}).
		RegisterRoutes(r, authenticator)
	userHandler := user.NewHandler(users)
	userHandler.RegisterRoutes(r, authenticator)
	userHandler.RegisterAdminRoutes(r, authenticator, middleware.RequireAdmin)

	s := &session{api: r, db: db, redis: rdb, users: users}
	s.signIn(t, registerPath, testEmail)
	return s
}

func credentials(email string) map[string]string {
	return map[string]string{
		"email": email, "password": testPassword, "name": "User",
	}
}

func (s *session) signIn(t *testing.T, path, email string) {
	t.Helper()
	w := s.call(t, http.MethodPost, path, credentials(email))
	require.Less(t, w.Code, http.StatusMultipleChoices, w.Body.String())
	var body struct {
		Data auth.AuthResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	s.userID = body.Data.User.ID
	s.accessToken = body.Data.Tokens.AccessToken
}

func (s *session) call(
	t *testing.T,
	method, path string,
	body any,
) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+s.accessToken)
	if s.cookie != nil {
		r.AddCookie(s.cookie)
	}
	w := httptest.NewRecorder()
	s.api.ServeHTTP(w, r)
	if header := w.Header().Get("Set-Cookie"); header != "" {
		s.cookie, err = http.ParseSetCookie(header)
		require.NoError(t, err)
	}
	return w
}

func TestRefreshToken_TravelsOnlyInACookieThatScriptsCannotRead(t *testing.T) {
	s := newSession(t)
	for _, request := range []struct{ path, email string }{
		{registerPath, "other@example.com"},
		{loginPath, testEmail},
		{refreshPath, testEmail},
	} {
		t.Run(request.path, func(t *testing.T) {
			w := s.call(t,
				http.MethodPost, request.path, credentials(request.email))
			require.Less(t, w.Code, http.StatusMultipleChoices)
			require.True(t, s.cookie.HttpOnly)
			require.NotEmpty(t, s.cookie.Value)
			require.NotContains(t, w.Body.String(), s.cookie.Value)
			require.NotContains(t, w.Body.String(), "refresh")
		})
	}
}

func TestLogout_EndsTheSessionOfTheCookie(t *testing.T) {
	s := newSession(t)
	cookie := s.cookie

	require.Equal(t, http.StatusNoContent,
		s.call(t, http.MethodPost, logoutPath, nil).Code)
	require.Empty(t, s.cookie.Value)
	require.Negative(t, s.cookie.MaxAge)

	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodGet, mePath, nil).Code)
	s.cookie = cookie
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodPost, refreshPath, nil).Code)
}

func TestAuthenticator_StoreFailureIsNotAnInvalidToken(t *testing.T) {
	s := newSession(t)
	require.Equal(t, http.StatusOK,
		s.call(t, http.MethodGet, mePath, nil).Code)

	require.NoError(t, s.redis.Close())

	require.Equal(t, http.StatusInternalServerError,
		s.call(t, http.MethodGet, mePath, nil).Code)
}

func TestAuthenticator_ARoleChangeAppliesToATokenInUse(t *testing.T) {
	s := newSession(t)
	profile := usersPath + "/" + s.userID
	require.NoError(t,
		s.users.SetRole(t.Context(), s.userID, user.RoleAdmin))
	s.signIn(t, loginPath, testEmail)
	require.Equal(t, http.StatusOK,
		s.call(t, http.MethodGet, profile, nil).Code)

	require.NoError(t,
		s.users.SetRole(t.Context(), s.userID, user.RoleUser))

	require.Equal(t, http.StatusForbidden,
		s.call(t, http.MethodGet, profile, nil).Code)
	require.Equal(t, http.StatusForbidden,
		s.call(t, http.MethodPut, profile,
			map[string]string{"role": user.RoleAdmin}).Code)
	account, err := s.users.GetByID(t.Context(), s.userID)
	require.NoError(t, err)
	require.Equal(t, user.RoleUser, account.Role)
}

func TestWrongCurrentPasswordIsForbiddenNotUnauthorized(t *testing.T) {
	s := newSession(t)

	for path, call := range map[string]struct {
		method string
		body   map[string]string
	}{
		"/auth/change-password": {http.MethodPost, map[string]string{
			"current_password": "a typo", "new_password": "another password",
		}},
		"/users/me/email": {http.MethodPut, map[string]string{
			"current_password": "a typo", "new_email": "new@example.com",
		}},
	} {
		t.Run(path, func(t *testing.T) {
			w := s.call(t, call.method, path, call.body)
			require.Equal(t, http.StatusForbidden, w.Code)
			require.Contains(
				t,
				w.Body.String(),
				"current password is incorrect",
			)
		})
	}
}

func TestDeletingAnAccountRemovesEverythingItOwns(t *testing.T) {
	s := newSession(t)
	owned := map[string]string{
		"alert_rules": `
			INSERT INTO alert_rules (user_id, name, topic, predicate)
			VALUES ($1, 'every entry', 'kev_added', '')`,
		"alert_channels": `
			INSERT INTO alert_channels (user_id, type, label, config_enc, nonce)
			VALUES ($1, 'slack', 'mine', '', '')`,
		"telegram_webhooks": `
			INSERT INTO telegram_webhooks
				(user_id, webhook_uuid, secret_token, bot_token_enc, bot_token_nonce)
			VALUES ($1, gen_random_uuid(), '', '', '')`,
	}
	for table, insert := range owned {
		_, err := s.db.Exec(insert, s.userID)
		require.NoError(t, err, table)
	}

	require.Equal(t, http.StatusNoContent,
		s.call(t, http.MethodDelete, accountPath, nil).Code)

	for table := range owned {
		var rows int
		require.NoError(t, s.db.Get(&rows, "SELECT count(*) FROM "+table))
		require.Zero(t, rows, table)
	}
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodGet, mePath, nil).Code)
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodPost, refreshPath, nil).Code)
}

func TestAdminUserList_CorrectsPageNumbersOutOfRange(t *testing.T) {
	s := newSession(t)
	require.NoError(t,
		s.users.SetRole(t.Context(), s.userID, user.RoleAdmin))

	for query, want := range map[string]core.Meta{
		"page_size=0":           {Page: 1, PageSize: 20},
		"page_size=-1&page=-1":  {Page: 1, PageSize: 20},
		"page_size=1000":        {Page: 1, PageSize: 100},
		"page_size=many&page=x": {Page: 1, PageSize: 20},
		"page_size=5&page=2":    {Page: 2, PageSize: 5},
	} {
		t.Run(query, func(t *testing.T) {
			w := s.call(t, http.MethodGet, usersPath+"?"+query, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			var body struct {
				Meta core.Meta `json:"meta"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			want.Total, want.TotalPages = 1, 1
			require.Equal(t, want, body.Meta)
		})
	}
}

func TestTheEmailOfADeletedAccountIsFree(t *testing.T) {
	s := newSession(t)
	remove := func() {
		require.Equal(t, http.StatusNoContent,
			s.call(t, http.MethodDelete, accountPath, nil).Code)
	}

	remove()
	s.signIn(t, registerPath, testEmail)

	remove()
	s.signIn(t, registerPath, "other@example.com")
	w := s.call(t, http.MethodPut, accountPath+"/email", map[string]string{
		"current_password": testPassword, "new_email": testEmail,
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
