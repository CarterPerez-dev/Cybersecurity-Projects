/*
©AngelaMos | 2026
handler_test.go

Tests for the routes of sessions and accounts, from the request to the database

The requests go through the real handlers, services and token checks of auth
and user, to a Postgres in a container.

Tests:
  The refresh token is in an HttpOnly cookie and never in a body
  Whoever reads the database finds no password, and no token that works
  A login is one session, with its browser and the address of the last use
  A logout or an ended session is over at once, on that device and on no other
  A new password or a logout everywhere ends all sessions, but not the next login
  A change that Postgres refuses is a 500, and not taken for a wrong password
  A new account is stored as it was sent, and capitals in its address do not count
  A new role applies to a token that is already in use
  Deleting an account removes what it owns, and nothing of anybody else
  The list of accounts corrects page numbers that are out of range

Connects to:
  handler.go, service.go, verifier.go - the code under test, in auth and user
  service_test.go - has newJWT()
  testdb.go - starts Postgres
*/

package auth_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const (
	testEmail     = "user@example.com"
	registerPath  = "/auth/register"
	loginPath     = "/auth/login"
	refreshPath   = "/auth/refresh"
	logoutPath    = "/auth/logout"
	logoutAllPath = "/auth/logout-all"
	passwordPath  = "/auth/change-password"
	sessionsPath  = "/auth/sessions"
	mePath        = "/auth/me"
	accountPath   = "/users/me"
	usersPath     = "/admin/users"
)

type session struct {
	api         http.Handler
	db          *sqlx.DB
	users       *user.Service
	browser     string
	address     string
	userID      string
	accessToken string
	cookie      *http.Cookie
}

func newSession(t *testing.T) *session {
	t.Helper()
	db := testdb.New(t)
	tokens := newJWT(t, accessLifetime, refreshLifetime)
	users := user.NewService(user.NewRepository(db))
	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo:         auth.NewRepository(db),
		JWT:          tokens,
		UserProvider: users,
	})
	authenticator := middleware.Authenticator(
		auth.NewVerifier(tokens, service, users))

	r := chi.NewRouter()
	auth.NewHandlerWithConfig(auth.HandlerConfig{Service: service}).
		RegisterRoutes(r, authenticator)
	userHandler := user.NewHandler(users)
	userHandler.RegisterRoutes(r, authenticator)
	userHandler.RegisterAdminRoutes(r, authenticator, middleware.RequireAdmin)

	s := &session{api: r, db: db, users: users, address: "192.0.2.1"}
	s.register(t, testEmail)
	s.logIn(t, testEmail)
	return s
}

func credentials(email string) map[string]string {
	return map[string]string{
		"email": email, "password": testPassword, "name": "User",
	}
}

func (s *session) register(t *testing.T, email string) {
	t.Helper()
	w := s.call(t, http.MethodPost, registerPath, credentials(email))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}

func (s *session) logIn(t *testing.T, email string) {
	t.Helper()
	w := s.call(t, http.MethodPost, loginPath, credentials(email))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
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
	r.RemoteAddr = net.JoinHostPort(s.address, "12345")
	r.Header.Set("User-Agent", s.browser)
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
	for _, path := range []string{loginPath, refreshPath} {
		t.Run(path, func(t *testing.T) {
			w := s.call(t, http.MethodPost, path, credentials(testEmail))
			require.Equal(t, http.StatusOK, w.Code)
			require.True(t, s.cookie.HttpOnly)
			require.NotEmpty(t, s.cookie.Value)
			require.NotContains(t, w.Body.String(), s.cookie.Value)
			require.NotContains(t, w.Body.String(), "refresh")
		})
	}
}

func TestDatabase_HasNoPasswordAndNoTokenThatWorks(t *testing.T) {
	s := newSession(t)
	var stored []string
	require.NoError(t, s.db.Select(&stored, `
		SELECT u::text FROM users u
		 UNION ALL
		SELECT t::text FROM refresh_tokens t`))
	require.Len(t, stored, 2)
	for _, row := range stored {
		require.NotContains(t, row, testPassword)
		require.NotContains(t, row, s.cookie.Value)
		require.NotContains(t, row, s.accessToken)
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
	s.cookie = nil
	require.Equal(t, http.StatusBadRequest,
		s.call(t, http.MethodPost, refreshPath, nil).Code)
	s.cookie = cookie
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodPost, refreshPath, nil).Code)
}

func TestLogout_WorksWithACookieThatNobodyKnows(t *testing.T) {
	s := newSession(t)
	old, err := http.ParseSetCookie(s.cookie.Name + "=forgotten")
	require.NoError(t, err)
	for _, cookie := range []*http.Cookie{nil, old} {
		s.logIn(t, testEmail)
		s.cookie = cookie
		require.Equal(t, http.StatusNoContent,
			s.call(t, http.MethodPost, logoutPath, nil).Code)
		require.Equal(t, http.StatusUnauthorized,
			s.call(t, http.MethodGet, mePath, nil).Code)
	}
}

func TestStoreFailure_IsNeitherAnInvalidTokenNorAWrongPassword(t *testing.T) {
	s := newSession(t)
	require.Equal(t, http.StatusOK,
		s.call(t, http.MethodGet, mePath, nil).Code)

	require.NoError(t, s.db.Close())

	for path, method := range map[string]string{
		mePath: http.MethodGet, refreshPath: http.MethodPost,
		loginPath: http.MethodPost, registerPath: http.MethodPost,
	} {
		require.Equal(t, http.StatusInternalServerError,
			s.call(t, method, path, credentials(testEmail)).Code, path)
	}
}

func TestAuthenticator_ASessionThatNobodyKnowsIsOver(t *testing.T) {
	s := newSession(t)
	_, err := s.db.Exec(`DELETE FROM refresh_tokens`)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodGet, mePath, nil).Code)
}

func TestAccount_IsTheSameInBothAPIs(t *testing.T) {
	s := newSession(t)
	account := func(path string) auth.UserResponse {
		w := s.call(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Data auth.UserResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		body.Data.CreatedAt = body.Data.CreatedAt.UTC()
		return body.Data
	}
	stored := account(accountPath)
	require.WithinDuration(t, time.Now(), stored.CreatedAt, time.Hour)
	require.Equal(t, auth.UserResponse{
		ID: s.userID, Email: testEmail, Name: "User", Role: user.RoleUser,
		Tier: user.TierFree, CreatedAt: stored.CreatedAt,
	}, stored)
	require.Equal(t, stored, account(mePath))
}

func (s *session) list(t *testing.T) []auth.SessionInfo {
	t.Helper()
	w := s.call(t, http.MethodGet, sessionsPath, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Data auth.SessionsResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Data.Sessions
}

func (s *session) onAnotherDevice(t *testing.T, email string) *session {
	t.Helper()
	device := *s
	device.logIn(t, email)
	return &device
}

func TestSessions_ALoginStaysOneSessionThroughItsRefreshes(t *testing.T) {
	laptop := newSession(t)
	first := laptop.list(t)
	require.Len(t, first, 1)

	for range 2 {
		require.Equal(t, http.StatusOK,
			laptop.call(t, http.MethodPost, refreshPath, nil).Code)
	}
	renewed := laptop.list(t)
	require.Len(t, renewed, 1)
	require.Equal(t, first[0].ID, renewed[0].ID)
	require.True(t, renewed[0].ExpiresAt.After(first[0].ExpiresAt))
	require.True(t, renewed[0].CreatedAt.After(first[0].CreatedAt))

	phone := laptop.onAnotherDevice(t, testEmail)
	require.Len(t, phone.list(t), 2)
}

func TestSessions_EndingOneEndsItAtOnceAndNoOther(t *testing.T) {
	laptop := newSession(t)
	lost := sessionsPath + "/" + laptop.list(t)[0].ID
	phone := laptop.onAnotherDevice(t, testEmail)
	laptop.register(t, "other@example.com")
	stranger := laptop.onAnotherDevice(t, "other@example.com")
	require.Equal(t, http.StatusOK,
		laptop.call(t, http.MethodPost, refreshPath, nil).Code)

	require.Equal(t, http.StatusNotFound,
		stranger.call(t, http.MethodDelete, lost, nil).Code)
	require.Equal(t, http.StatusOK,
		laptop.call(t, http.MethodGet, mePath, nil).Code)

	require.Equal(t, http.StatusNoContent,
		phone.call(t, http.MethodDelete, lost, nil).Code)
	require.Equal(t, http.StatusUnauthorized,
		laptop.call(t, http.MethodGet, mePath, nil).Code)
	require.Equal(t, http.StatusUnauthorized,
		laptop.call(t, http.MethodPost, refreshPath, nil).Code)
	require.Len(t, phone.list(t), 1)

	for _, id := range []string{
		lost, sessionsPath + "/" + uuid.NewString(), sessionsPath + "/1",
	} {
		require.Equal(t, http.StatusNotFound,
			phone.call(t, http.MethodDelete, id, nil).Code, id)
	}
}

func TestSessions_NameTheBrowserAndTheAddressOfTheLastUse(t *testing.T) {
	s := newSession(t)
	for _, use := range []struct{ path, browser, address string }{
		{loginPath, "Firefox/145.0", "203.0.113.1"},
		{refreshPath, "Firefox/146.0", "2001:db8::1"},
	} {
		s.browser, s.address = use.browser, use.address
		require.Equal(t, http.StatusOK, s.call(t,
			http.MethodPost, use.path, credentials(testEmail)).Code)
		newest := s.list(t)[0]
		require.Equal(t, use.browser, newest.UserAgent)
		require.Equal(t, use.address, newest.IPAddress)
	}
}

func TestSessions_AnExpiredOneIsNotListed(t *testing.T) {
	laptop := newSession(t)
	expired := laptop.list(t)[0].ID
	phone := laptop.onAnotherDevice(t, testEmail)
	_, err := laptop.db.Exec(`
		UPDATE refresh_tokens SET expires_at = now() - interval '1 second'
		 WHERE family_id = $1`, expired)
	require.NoError(t, err)

	listed := phone.list(t)
	require.Len(t, listed, 1)
	require.NotEqual(t, expired, listed[0].ID)
	require.Equal(t, http.StatusUnauthorized,
		laptop.call(t, http.MethodPost, refreshPath, nil).Code)
}

func TestSessions_AllOfOneUserEndAtOnceButNotTheNextOne(t *testing.T) {
	for path, password := range map[string]string{
		logoutAllPath: testPassword, passwordPath: newPassword,
	} {
		t.Run(path, func(t *testing.T) {
			laptop := newSession(t)
			phone := laptop.onAnotherDevice(t, testEmail)
			laptop.register(t, "other@example.com")
			stranger := laptop.onAnotherDevice(t, "other@example.com")

			fields := credentials(testEmail)
			fields["current_password"] = testPassword
			fields["new_password"] = password
			require.Equal(t, http.StatusNoContent,
				phone.call(t, http.MethodPost, path, fields).Code)
			for _, device := range []*session{laptop, phone} {
				require.Equal(t, http.StatusUnauthorized,
					device.call(t, http.MethodGet, mePath, nil).Code)
				require.Equal(t, http.StatusUnauthorized,
					device.call(t, http.MethodPost, refreshPath, nil).Code)
			}
			require.Equal(t, http.StatusOK,
				stranger.call(t, http.MethodGet, mePath, nil).Code)

			fields["password"] = password
			phone.accessToken = answerOf(t, phone.call(
				t, http.MethodPost, loginPath, fields)).Tokens.AccessToken
			require.Equal(t, http.StatusOK,
				phone.call(t, http.MethodGet, mePath, nil).Code)
			require.Equal(t, http.StatusUnauthorized,
				laptop.call(t, http.MethodGet, mePath, nil).Code)
		})
	}
}

func TestAccount_AnAddressIsTheSameInCapitals(t *testing.T) {
	s := newSession(t)
	s.register(t, "Anna@Example.com")
	s.logIn(t, "ANNA@example.com")

	require.Equal(t, http.StatusOK, s.call(t,
		http.MethodPut, accountPath+"/email", map[string]string{
			"current_password": testPassword, "new_email": "Berta@Example.com",
		}).Code)
	s.logIn(t, "berta@example.com")
	require.Equal(t, http.StatusConflict, s.call(t,
		http.MethodPost, registerPath, credentials("BERTA@example.com")).Code)
}

func TestAuthenticator_ARoleChangeAppliesToATokenInUse(t *testing.T) {
	s := newSession(t)
	profile := usersPath + "/" + s.userID
	require.NoError(t,
		s.users.SetRole(t.Context(), s.userID, user.RoleAdmin))
	s.logIn(t, testEmail)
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
		passwordPath: {http.MethodPost, map[string]string{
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

func TestAChangeThatPostgresRefusesIsNotTheFaultOfTheClient(t *testing.T) {
	s := newSession(t)
	s.register(t, "other@example.com")
	other := s.onAnotherDevice(t, "other@example.com")
	require.NoError(t,
		s.users.SetRole(t.Context(), s.userID, user.RoleAdmin))
	itsSession := s.list(t)[0].ID
	_, err := s.db.Exec(`
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'the disk is full';
		END $$;
		CREATE TRIGGER refuse BEFORE INSERT OR UPDATE ON refresh_tokens
			EXECUTE FUNCTION refuse();
		CREATE TRIGGER refuse BEFORE INSERT OR UPDATE OR DELETE ON users
			EXECUTE FUNCTION refuse()`)
	require.NoError(t, err)

	fields := credentials(testEmail)
	fields["current_password"] = testPassword
	fields["new_password"] = newPassword
	fields["new_email"] = "new@example.com"
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, registerPath},
		{http.MethodPost, loginPath},
		{http.MethodPost, refreshPath},
		{http.MethodPost, logoutPath},
		{http.MethodPost, logoutAllPath},
		{http.MethodPost, passwordPath},
		{http.MethodDelete, sessionsPath + "/" + itsSession},
		{http.MethodPut, accountPath},
		{http.MethodPut, accountPath + "/email"},
		{http.MethodDelete, accountPath},
		{http.MethodPost, usersPath},
		{http.MethodPut, usersPath + "/" + other.userID},
		{http.MethodDelete, usersPath + "/" + other.userID},
	} {
		w := s.call(t, route.method, route.path, fields)
		require.Equal(t, http.StatusInternalServerError, w.Code, route)
		require.Contains(t, w.Body.String(), `"INTERNAL_ERROR"`, route)
		require.NotContains(t, w.Body.String(), "disk", route)
	}
	require.Equal(t, http.StatusOK,
		s.call(t, http.MethodGet, mePath, nil).Code)
}

func TestDeletingAnAccountRemovesWhatItOwnsAndNothingElse(t *testing.T) {
	s := newSession(t)
	s.register(t, "neighbor@example.com")
	neighbor := s.onAnotherDevice(t, "neighbor@example.com")
	for _, insert := range []string{
		`INSERT INTO alert_rules (user_id, name, topic, predicate)
		 VALUES ($1, 'every entry', 'kev_added', '')`,
		`INSERT INTO alert_history (rule_id, user_id, payload)
		 SELECT id, user_id, '{}' FROM alert_rules WHERE user_id = $1`,
		`INSERT INTO alert_channels (user_id, type, label, config_enc, nonce)
		 VALUES ($1, 'slack', 'mine', '', '')`,
		`INSERT INTO telegram_webhooks
			(user_id, webhook_uuid, secret_token, bot_token_enc, bot_token_nonce)
		 VALUES ($1, gen_random_uuid(), '', '', '')`,
	} {
		for _, userID := range []string{s.userID, neighbor.userID} {
			_, err := s.db.Exec(insert, userID)
			require.NoError(t, err, insert)
		}
	}

	require.Equal(t, http.StatusNoContent,
		s.call(t, http.MethodDelete, accountPath, nil).Code)

	for _, table := range []string{
		"alert_rules", "alert_history", "alert_channels", "telegram_webhooks",
		"refresh_tokens",
	} {
		var owners []string
		require.NoError(t, s.db.Select(&owners, "SELECT user_id FROM "+table))
		require.Equal(t, []string{neighbor.userID}, owners, table)
	}
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodGet, mePath, nil).Code)
	require.Equal(t, http.StatusUnauthorized,
		s.call(t, http.MethodPost, refreshPath, nil).Code)
	require.Equal(t, http.StatusOK,
		neighbor.call(t, http.MethodGet, mePath, nil).Code)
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
	s.register(t, testEmail)
	s.logIn(t, testEmail)

	remove()
	s.register(t, "other@example.com")
	s.logIn(t, "other@example.com")
	w := s.call(t, http.MethodPut, accountPath+"/email", map[string]string{
		"current_password": testPassword, "new_email": testEmail,
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"email":"`+testEmail+`"`)
}
