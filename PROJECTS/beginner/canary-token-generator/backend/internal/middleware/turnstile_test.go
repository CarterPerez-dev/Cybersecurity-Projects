/*
©AngelaMos | 2026
turnstile_test.go

Tests for TurnstileVerify, with a fake verifier and with the real one

The real one asks a server that refuses the secret, and one that is not there.

Tests:
  The token comes from the header, or from the body if there is no header
  The next handler still gets the whole body
  A failed check is a 400, and a broken one a 503 with the reason in the log
  The verifier is asked even if there is no token

Connects to:
  turnstile.go - the code under test
  verifier.go - has the real verifier and the errors
*/

package middleware_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/turnstile"
)

type fakeVerifier struct {
	calls       atomic.Int32
	lastToken   atomic.Value
	lastFP      atomic.Value
	returnError error
}

func (f *fakeVerifier) Verify(_ context.Context, token, fp string) error {
	f.calls.Add(1)
	f.lastToken.Store(token)
	f.lastFP.Store(fp)
	return f.returnError
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(body); err != nil {
			return
		}
	})
}

func TestTurnstileVerify_HeaderTokenPasses(t *testing.T) {
	v := &fakeVerifier{}
	h := middleware.TurnstileVerify(v)(okHandler())

	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("CF-Turnstile-Response", "header-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, int32(1), v.calls.Load())
	require.Equal(t, "header-token", v.lastToken.Load())
}

func TestTurnstileVerify_BodyTokenPasses(t *testing.T) {
	v := &fakeVerifier{}
	h := middleware.TurnstileVerify(v)(okHandler())

	r := httptest.NewRequest(http.MethodPost, "/",
		strings.NewReader(`{"cf_turnstile_response":"body-token","other":1}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "body-token", v.lastToken.Load())
}

func TestTurnstileVerify_BodyPreservedForDownstream(t *testing.T) {
	v := &fakeVerifier{}
	h := middleware.TurnstileVerify(v)(okHandler())

	body := `{"cf_turnstile_response":"t","foo":"bar"}`
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	require.Equal(t, body, w.Body.String(),
		"downstream handler must still read the original body")
}

func TestTurnstileVerify_FailedChallengeIsABadRequest(t *testing.T) {
	for _, failure := range []error{
		turnstile.ErrEmptyToken,
		fmt.Errorf("%w: [timeout-or-duplicate]", turnstile.ErrVerifyFailed),
	} {
		t.Run(failure.Error(), func(t *testing.T) {
			v := &fakeVerifier{returnError: failure}
			h := middleware.TurnstileVerify(v)(okHandler())

			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))

			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Contains(t, w.Body.String(), `"TURNSTILE_FAILED"`)
			require.Contains(t, w.Body.String(), "do it again",
				"the form shows this to the visitor")
		})
	}
}

func TestTurnstileVerify_BrokenCheckIsLoggedAndUnavailable(t *testing.T) {
	refusingTheSecret := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(
				w,
				`{"success":false,"error-codes":["invalid-input-secret"]}`,
			); err != nil {
				t.Errorf("write siteverify answer: %v", err)
			}
		}),
	)
	t.Cleanup(refusingTheSecret.Close)

	for name, tc := range map[string]struct{ url, cause string }{
		"wrong secret": {refusingTheSecret.URL, "invalid-input-secret"},
		"unreachable":  {"http://127.0.0.1:1", "call siteverify"},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			verifier := turnstile.NewVerifier(
				turnstile.Config{SecretKey: "secret", VerifyURL: tc.url},
				nil,
			)
			h := middleware.Logger(logger)(
				middleware.TurnstileVerify(verifier)(okHandler()),
			)

			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set("CF-Turnstile-Response", "solved")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			require.Equal(t, http.StatusServiceUnavailable, w.Code)
			require.Contains(t, w.Body.String(), `"SERVICE_UNAVAILABLE"`)
			require.Contains(t, logs.String(), tc.cause)
		})
	}
}

func TestTurnstileVerify_HeaderWinsOverBody(t *testing.T) {
	v := &fakeVerifier{}
	h := middleware.TurnstileVerify(v)(okHandler())

	r := httptest.NewRequest(http.MethodPost, "/",
		strings.NewReader(`{"cf_turnstile_response":"body-token"}`))
	r.Header.Set("CF-Turnstile-Response", "header-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	require.Equal(t, "header-token", v.lastToken.Load())
}

func TestTurnstileVerify_NoTokenStillCallsVerifier(t *testing.T) {
	v := &fakeVerifier{}
	h := middleware.TurnstileVerify(v)(okHandler())

	r := httptest.NewRequest(http.MethodPost, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	require.Equal(t, int32(1), v.calls.Load())
	require.Empty(t, v.lastToken.Load())
}
