/*
©AngelaMos | 2026
answers_test.go

Tests for what the client is told when it registers, logs in or refreshes

They need no database. There is one account, and tokenStore finds the refresh
token that a test gives it, whatever the client sends.

Tests:
  A registration answers with the account, without a token or a cookie
  The answer, the token and the cookie have the configured lifetimes
  The browser sends the cookie only to the routes of auth and only from this
    site, and a logout removes the same cookie
  A refresh token that has expired renews nothing
  A new password has 8 to 128 characters
  A field that breaks a rule is refused by its name, and so is a broken body
  A wrong password gets the same answer as an address that nobody has
  Every answer has the day on which the account was created
  Somebody can log in without the default rules, and the log says why
  A session ID that is no UUID is answered with 404
  Sessions that cannot be read are a 500 and no empty list
  A user agent that Postgres cannot store is repaired
  The claim sid is the ID of the session, also after a refresh
  A logout ends the session of the access token and that of the cookie
  A field that is missing is called by its name in the JSON
  A request whose time is over does not get a password checked or hashed
  A login says so if the account cannot be looked up, not "wrong password", and
    a token does not become invalid by that
  A copied token ends its session. The answer and the log say so only if it did

Connects to:
  service.go, handler.go, jwt.go, verifier.go - the code under test
  service_test.go - has newJWT(), logIn() and the passwords
*/

package auth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

type account struct {
	auth.UserProvider
	info auth.UserInfo
}

func newAccount(t *testing.T) account {
	t.Helper()
	hash, err := core.HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	return account{info: auth.UserInfo{
		ID:           uuid.NewString(),
		Email:        testEmail,
		PasswordHash: hash,
		CreatedAt:    time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
	}}
}

func (a account) GetByEmail(
	_ context.Context,
	email string,
) (*auth.UserInfo, error) {
	if email != a.info.Email {
		return nil, core.ErrNotFound
	}
	return &a.info, nil
}

func (a account) GetByID(context.Context, string) (*auth.UserInfo, error) {
	return &a.info, nil
}

func (a account) Create(
	context.Context,
	string, string, string,
) (*auth.UserInfo, error) {
	return &a.info, nil
}

type tokenStore struct {
	auth.Repository
	stored  *auth.RefreshToken
	created *auth.RefreshToken
	refusal error
	ended   []string
}

func (s *tokenStore) Create(
	_ context.Context,
	token *auth.RefreshToken,
	_ int,
) error {
	s.created = token
	return nil
}

func (s *tokenStore) Rotate(
	_ context.Context,
	_ string,
	next *auth.RefreshToken,
	_ int,
) error {
	s.created = next
	return nil
}

func (s *tokenStore) FindByHash(
	context.Context,
	string,
) (*auth.RefreshToken, error) {
	return s.stored, nil
}

func (s *tokenStore) IsSessionOver(context.Context, string) (bool, error) {
	return false, nil
}

func (s *tokenStore) RevokeSession(
	_ context.Context,
	_, sessionID string,
) error {
	if s.refusal != nil {
		return s.refusal
	}
	s.ended = append(s.ended, sessionID)
	return nil
}

func (s *tokenStore) GetActiveSessionsForUser(
	context.Context,
	string,
) ([]auth.RefreshToken, error) {
	return nil, s.refusal
}

func (*tokenStore) ReplacePassword(
	context.Context,
	string, string,
	int,
) error {
	return nil
}

func validToken() *auth.RefreshToken {
	return &auth.RefreshToken{
		ID:        uuid.NewString(),
		FamilyID:  uuid.NewString(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
}

func serviceOf(
	t *testing.T,
	tokens *auth.JWTManager,
	store *tokenStore,
) (http.Handler, *auth.Service) {
	t.Helper()
	somebody := newAccount(t)
	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo: store, JWT: tokens, UserProvider: somebody,
	})
	api := chi.NewRouter()
	auth.NewHandlerWithConfig(auth.HandlerConfig{Service: service}).
		RegisterRoutes(api, middleware.Authenticator(
			auth.NewVerifier(tokens, service, somebody)))
	return api, service
}

func send(
	t *testing.T,
	api http.Handler,
	method, path, accessToken string,
) *httptest.ResponseRecorder {
	t.Helper()
	return sendFields(
		t, api, method, path, accessToken, credentials(testEmail))
}

func sendFields(
	t *testing.T,
	api http.Handler,
	method, path, accessToken string,
	fields map[string]string,
) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(fields)
	require.NoError(t, err)
	return sendBody(api, method, path, accessToken, string(body))
}

func sendBody(
	api http.Handler,
	method, path, accessToken, body string,
) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+accessToken)
	r.Header.Set("User-Agent", "caf\xe9 browser")
	r.Header.Set("Cookie", "mts_rt=token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	return w
}

func answerOf(
	t *testing.T,
	w *httptest.ResponseRecorder,
) auth.AuthResponse {
	t.Helper()
	require.Less(t, w.Code, http.StatusMultipleChoices, w.Body.String())
	var answer struct {
		Data auth.AuthResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	return answer.Data
}

type tokenClaims struct {
	Expires   int64  `json:"exp"`
	SessionID string `json:"sid"`
}

func claimsOf(t *testing.T, accessToken string) tokenClaims {
	t.Helper()
	parts := strings.Split(accessToken, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims tokenClaims
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

func TestAnswers_ARegistrationStartsNoSession(t *testing.T) {
	store := &tokenStore{}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	w := send(t, api, http.MethodPost, registerPath, "")
	require.Equal(t, http.StatusCreated, w.Code)
	require.Nil(t, store.created)
	require.Empty(t, w.Header().Values("Set-Cookie"))

	var answer struct {
		Data map[string]map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	require.Len(t, answer.Data, 1)
	require.Equal(t, testEmail, answer.Data["user"]["email"])
}

func TestAnswers_HaveTheConfiguredLifetimes(t *testing.T) {
	const access, refresh = 2 * time.Hour, 36 * time.Hour
	api, _ := serviceOf(t,
		newJWT(t, access, refresh), &tokenStore{stored: validToken()})
	for _, path := range []string{loginPath, refreshPath} {
		t.Run(path, func(t *testing.T) {
			w := send(t, api, http.MethodPost, path, "")
			tokens := answerOf(t, w).Tokens
			require.Equal(t, "Bearer", tokens.TokenType)
			require.InDelta(t, access.Seconds(), tokens.ExpiresIn, 0)
			require.WithinDuration(t,
				time.Now().Add(access), tokens.ExpiresAt, time.Minute)
			require.Equal(t, tokens.ExpiresAt.Unix(),
				claimsOf(t, tokens.AccessToken).Expires)

			cookie, err := http.ParseSetCookie(w.Header().Get("Set-Cookie"))
			require.NoError(t, err)
			require.WithinDuration(t,
				time.Now().Add(refresh), cookie.Expires, time.Minute)
			require.Zero(t, cookie.MaxAge)
		})
	}
}

func TestAnswers_TheCookieIsForTheRoutesOfAuthOnThisSiteOnly(t *testing.T) {
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour),
		&tokenStore{stored: validToken()})
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken
	for _, path := range []string{loginPath, refreshPath, logoutPath} {
		w := send(t, api, http.MethodPost, path, accessToken)
		cookie, err := http.ParseSetCookie(w.Header().Get("Set-Cookie"))
		require.NoError(t, err)
		require.Equal(t, "/api/v1/auth", cookie.Path, path)
		require.Equal(t, http.SameSiteStrictMode, cookie.SameSite, path)
		require.True(t, cookie.HttpOnly, path)
	}
}

func TestAnswers_AnExpiredRefreshTokenRenewsNothing(t *testing.T) {
	expired := validToken()
	expired.ExpiresAt = time.Now().Add(-time.Second)
	store := &tokenStore{stored: expired}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)

	w := send(t, api, http.MethodPost, refreshPath, "")
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Contains(t, w.Body.String(), `"TOKEN_EXPIRED"`)
	require.Nil(t, store.created)
	require.Empty(t, w.Header().Values("Set-Cookie"))
}

func TestAnswers_ANewPasswordIsNeitherShortNorEndless(t *testing.T) {
	const shortest, longest = 8, 128
	const refused = http.StatusBadRequest
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), &tokenStore{})
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken
	for path, accepted := range map[string]int{
		registerPath: http.StatusCreated,
		passwordPath: http.StatusNoContent,
	} {
		for length, status := range map[int]int{
			shortest - 1: refused, shortest: accepted,
			longest: accepted, longest + 1: refused,
		} {
			password := strings.Repeat("x", length)
			w := sendFields(t, api, http.MethodPost, path, accessToken,
				map[string]string{
					"email": testEmail, "name": "User", "password": password,
					"current_password": testPassword, "new_password": password,
				})
			require.Equal(t, status, w.Code, "%s: %d characters", path, length)
		}
	}
}

func TestAnswers_SayWhichFieldBreaksTheRules(t *testing.T) {
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), &tokenStore{})
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken
	longAddress := strings.Repeat("x", 244) + "@example.com"
	for _, tc := range []struct{ path, field, value, problem string }{
		{registerPath, "email", "", "is required"},
		{registerPath, "email", "nobody", "must be a valid email"},
		{registerPath, "email", longAddress, "must be at most 255"},
		{registerPath, "name", "", "is required"},
		{registerPath, "name", longAddress, "must be at most 100"},
		{registerPath, "password", "", "is required"},
		{loginPath, "email", "", "is required"},
		{loginPath, "email", "nobody", "must be a valid email"},
		{loginPath, "email", longAddress, "must be at most 255"},
		{loginPath, "password", "", "is required"},
		{loginPath, "password", "short", "must be at least 8"},
		{loginPath, "password", longAddress, "must be at most 128"},
	} {
		fields := credentials(testEmail)
		fields[tc.field] = tc.value
		w := sendFields(t, api, http.MethodPost, tc.path, "", fields)
		require.Equal(t, http.StatusBadRequest, w.Code, tc)
		require.Contains(t, w.Body.String(),
			`"message":"`+tc.field+" "+tc.problem)
	}

	for _, path := range []string{registerPath, loginPath, passwordPath} {
		w := sendBody(api, http.MethodPost, path, accessToken, "{")
		require.Equal(t, http.StatusBadRequest, w.Code, path)
		require.Contains(t, w.Body.String(), "invalid request body", path)
	}
}

func TestAnswers_AWrongPasswordLooksLikeAnUnknownAddress(t *testing.T) {
	store := &tokenStore{}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	var answers []string
	for _, fields := range []map[string]string{
		{"email": testEmail, "password": newPassword},
		{"email": "nobody@example.com", "password": testPassword},
	} {
		w := sendFields(t, api, http.MethodPost, loginPath, "", fields)
		require.Equal(t, http.StatusUnauthorized, w.Code)
		require.Empty(t, w.Header().Values("Set-Cookie"))
		answers = append(answers, w.Body.String())
	}
	require.Contains(t, answers[0], "invalid email or password")
	require.Equal(t, answers[0], answers[1])
	require.Nil(t, store.created)
}

func TestAnswers_SayWhenTheAccountWasCreated(t *testing.T) {
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour),
		&tokenStore{stored: validToken()})
	const created = `"created_at":"2026-03-04T05:06:07Z"`
	accessToken := ""
	for _, path := range []string{registerPath, loginPath, refreshPath} {
		w := send(t, api, http.MethodPost, path, "")
		require.Contains(t, w.Body.String(), created, path)
		accessToken = answerOf(t, w).Tokens.AccessToken
	}
	w := send(t, api, http.MethodGet, mePath, accessToken)
	require.Contains(t, w.Body.String(), created, mePath)
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	usual := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() {
		slog.SetDefault(usual)
		log.SetOutput(os.Stderr)
	})
	return &logged
}

func TestAnswers_ALoginWorksWithoutTheDefaultRules(t *testing.T) {
	api, service := serviceOf(t,
		newJWT(t, time.Hour, time.Hour), &tokenStore{})
	service.SetRuleSeeder(func(context.Context, string) error {
		return errors.New("rules refused")
	})
	for _, path := range []string{registerPath, loginPath} {
		logged := captureLog(t)
		answerOf(t, send(t, api, http.MethodPost, path, ""))
		require.Contains(t, logged.String(), "rules refused", path)
	}
}

func TestAnswers_ABrokenUserAgentIsRepaired(t *testing.T) {
	for _, path := range []string{loginPath, refreshPath} {
		store := &tokenStore{stored: validToken()}
		api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
		answerOf(t, send(t, api, http.MethodPost, path, ""))
		require.Equal(t, "caf\uFFFD browser", store.created.UserAgent, path)
	}
}

func TestAnswers_TheAccessTokenNamesItsSession(t *testing.T) {
	store := &tokenStore{stored: validToken()}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	for _, path := range []string{loginPath, refreshPath} {
		tokens := answerOf(t, send(t, api, http.MethodPost, path, "")).Tokens
		require.Equal(t, store.created.FamilyID,
			claimsOf(t, tokens.AccessToken).SessionID, path)
	}
	require.Equal(t, store.stored.FamilyID, store.created.FamilyID,
		"a refresh has to continue the session")
}

func TestAnswers_ALogoutEndsTheSessionsOfTheTokenAndOfTheCookie(t *testing.T) {
	store := &tokenStore{stored: validToken()}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken
	ofTheToken := claimsOf(t, accessToken).SessionID
	ofTheCookie := store.stored.FamilyID
	require.NotEqual(t, ofTheToken, ofTheCookie)

	w := send(t, api, http.MethodPost, logoutPath, accessToken)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.ElementsMatch(t, []string{ofTheToken, ofTheCookie}, store.ended)
}

func TestAnswers_CallAFieldAsTheClientDoes(t *testing.T) {
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), &tokenStore{})
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken

	w := send(t, api, http.MethodPost, passwordPath, accessToken)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(),
		"current_password is required; new_password is required")
}

func TestAnswers_NoPasswordIsCheckedAfterTheTimeOfARequest(t *testing.T) {
	_, service := serviceOf(t, newJWT(t, time.Hour, time.Hour), &tokenStore{})
	over, cancel := context.WithDeadline(t.Context(), time.Now())
	defer cancel()
	logIn := func(email string) error {
		_, err := service.Login(over, auth.LoginRequest{
			Email: email, Password: testPassword,
		}, "", "")
		return err
	}
	for name, attempt := range map[string]func() error{
		"a login": func() error { return logIn(testEmail) },
		"a login with an unknown address": func() error {
			return logIn("nobody@example.com")
		},
		"a registration": func() error {
			_, err := service.Register(over, auth.RegisterRequest{
				Email: testEmail, Password: testPassword, Name: "User",
			})
			return err
		},
		"a new password": func() error {
			return service.ChangePassword(
				over, "", testPassword, newPassword)
		},
	} {
		require.ErrorIs(t, attempt(), context.DeadlineExceeded, name)
	}
}

type unreachable struct {
	auth.UserProvider
	reason error
}

func (u unreachable) GetByEmail(
	context.Context,
	string,
) (*auth.UserInfo, error) {
	return nil, u.reason
}

func (u unreachable) GetByID(context.Context, string) (*auth.UserInfo, error) {
	return nil, u.reason
}

func TestAnswers_ATokenIsInvalidIfItsAccountIsGoneButNotIfTheDatabaseIs(
	t *testing.T,
) {
	tokens := newJWT(t, time.Hour, time.Hour)
	_, service := serviceOf(t, tokens, &tokenStore{})
	issued, err := tokens.CreateAccessToken(auth.AccessTokenClaims{
		UserID: "an account", SessionID: "a session",
	})
	require.NoError(t, err)

	refused := errors.New("connection refused")
	for reason, want := range map[error]error{
		core.ErrNotFound: core.ErrTokenInvalid, refused: refused,
	} {
		_, err := auth.NewVerifier(
			tokens, service, unreachable{reason: reason}).
			VerifyAccessToken(t.Context(), issued.Token)
		require.ErrorIs(t, err, want)
	}
}

func TestAnswers_ALoginWithoutADatabaseIsNoWrongPassword(t *testing.T) {
	reason := errors.New("connection refused")
	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		UserProvider: unreachable{reason: reason},
	})
	require.ErrorIs(t, logIn(t, service, testPassword), reason)
}

func TestAnswers_ASessionIDThatIsNoUUIDIsNotFound(t *testing.T) {
	store := &tokenStore{}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken

	w := send(t, api, http.MethodDelete, sessionsPath+"/1", accessToken)
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Contains(t, w.Body.String(), "session not found")
	require.Empty(t, store.ended)
}

func TestAnswers_SessionsThatCannotBeReadAreNoEmptyList(t *testing.T) {
	store := &tokenStore{}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	accessToken := answerOf(t,
		send(t, api, http.MethodPost, loginPath, "")).Tokens.AccessToken

	store.refusal = errors.New("connection refused")
	w := send(t, api, http.MethodGet, sessionsPath, accessToken)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.NotContains(t, w.Body.String(), "refused")
}

func TestAnswers_SayThatASessionEndedOnlyIfItDid(t *testing.T) {
	aMinuteAgo := time.Now().Add(-time.Minute)
	copied := validToken()
	copied.IsUsed, copied.UsedAt = true, &aMinuteAgo

	store := &tokenStore{stored: copied}
	api, _ := serviceOf(t, newJWT(t, time.Hour, time.Hour), store)
	logged := captureLog(t)
	w := send(t, api, http.MethodPost, refreshPath, "")
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Contains(t, w.Body.String(), `"TOKEN_REUSE_DETECTED"`)
	require.Contains(t, w.Body.String(), "its session has been ended")
	require.Equal(t, []string{copied.FamilyID}, store.ended)
	require.Contains(t, logged.String(), "session_id="+copied.FamilyID)

	logged.Reset()
	store.refusal = errors.New("update refused")
	w = send(t, api, http.MethodPost, refreshPath, "")
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.NotContains(t, w.Body.String(), "ended")
	require.Contains(t, logged.String(), "update refused")
	require.NotContains(t, logged.String(), "session ended")
}
