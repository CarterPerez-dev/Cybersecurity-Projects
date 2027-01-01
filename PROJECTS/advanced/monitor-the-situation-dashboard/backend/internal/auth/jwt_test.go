/*
©AngelaMos | 2026
jwt_test.go

Tests for the access tokens that let somebody in, and for the published key

The backend never signs a token that is wrong, so the tests do it themselves
with its key. They need no database.

Tests:
  A token gets in if this backend has signed it, for itself, as an access token
    of an account and a session. Without any one of these it is refused
  A token that has expired is refused with a code of its own
  Another service can check a token with the published key, which is not the
    private one

Connects to:
  jwt.go, verifier.go - the code under test
  answers_test.go - has serviceOf() and send()
  service_test.go - has jwtWith()
*/

package auth_test

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
)

func newKey(t *testing.T) (path string, key jwk.Key) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "private.pem")
	require.NoError(t, auth.GeneratePrivateKey(path))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	key, err = jwk.ParseKey(raw, jwk.WithPEM(true))
	require.NoError(t, err)
	return path, key
}

func sign(t *testing.T, key jwk.Key, claims map[string]any) string {
	t.Helper()
	builder := jwt.NewBuilder()
	for name, value := range claims {
		if value != nil {
			builder.Claim(name, value)
		}
	}
	token, err := builder.Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key))
	require.NoError(t, err)
	return string(signed)
}

func TestAccessToken_GetsInOnlyIfAllOfItIsRight(t *testing.T) {
	const invalid, expired = `"TOKEN_INVALID"`, `"TOKEN_EXPIRED"`
	path, itsKey := newKey(t)
	_, anotherKey := newKey(t)
	api, _ := serviceOf(t,
		jwtWith(t, path, time.Hour, time.Hour), &tokenStore{})
	right := map[string]any{
		"iss": issuer, "aud": audience, "type": "access",
		"sub": "an account", "sid": "a session",
		"exp": time.Now().Add(time.Hour),
	}
	require.Equal(t, http.StatusOK,
		send(t, api, http.MethodGet, mePath, sign(t, itsKey, right)).Code)

	for name, tc := range map[string]struct {
		key    jwk.Key
		wrong  map[string]any
		answer string
	}{
		"signed by somebody else": {anotherKey, nil, invalid},
		"of another issuer": {
			itsKey, map[string]any{"iss": "another"}, invalid,
		},
		"for another service": {
			itsKey, map[string]any{"aud": "another"}, invalid,
		},
		"for another purpose": {
			itsKey, map[string]any{"type": "invitation"}, invalid,
		},
		"without an account": {
			itsKey, map[string]any{"sub": nil}, invalid,
		},
		"without a session": {
			itsKey, map[string]any{"sid": nil}, invalid,
		},
		"too old": {
			itsKey, map[string]any{"exp": time.Now().Add(-time.Second)}, expired,
		},
	} {
		t.Run(name, func(t *testing.T) {
			claims := maps.Clone(right)
			maps.Copy(claims, tc.wrong)
			w := send(t, api, http.MethodGet, mePath, sign(t, tc.key, claims))
			require.Equal(t, http.StatusUnauthorized, w.Code)
			require.Contains(t, w.Body.String(), tc.answer)
		})
	}
}

func TestJWKS_AnotherServiceCanCheckATokenButNotSignOne(t *testing.T) {
	tokens := newJWT(t, time.Hour, time.Hour)
	w := httptest.NewRecorder()
	tokens.GetJWKSHandler()(w, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, "application/json", w.Header().Get("Content-Type"))
	require.Equal(t,
		"public, max-age=3600", w.Header().Get("Cache-Control"))
	published, err := jwk.Parse(w.Body.Bytes())
	require.NoError(t, err)
	require.Equal(t, 1, published.Len())
	key, _ := published.Key(0)
	isPrivate, err := jwk.IsPrivateKey(key)
	require.NoError(t, err)
	require.False(t, isPrivate)

	issued, err := tokens.CreateAccessToken(auth.AccessTokenClaims{
		UserID: "an account", SessionID: "a session",
	})
	require.NoError(t, err)
	_, err = jwt.Parse([]byte(issued.Token), jwt.WithKeySet(published))
	require.NoError(t, err)
}
