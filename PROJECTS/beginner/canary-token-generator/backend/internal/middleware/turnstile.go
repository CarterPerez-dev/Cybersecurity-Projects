/*
©AngelaMos | 2026
turnstile.go

Puts Cloudflare's human check in front of a route

The token of the widget is in the header CF-Turnstile-Response, or else in the
JSON body, which the next handler can still read. A failed check is a 400. If
the check itself does not work, the answer is a 503 and the reason is in the
log, because another try would not help the visitor.

Key exports:
  TurnstileVerify - The middleware
  TurnstileVerifier - What it asks

Connects to:
  main.go (canary) - puts it in front of POST /api/tokens, after the rate limits
  verifier.go - asks Cloudflare, but lets everybody through without a secret
  client.ts - sends the header
*/

package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/turnstile"
)

const (
	turnstileHeaderName       = "CF-Turnstile-Response"
	turnstileBodyFieldName    = "cf_turnstile_response"
	turnstileMaxBodyBytes     = 1 * 1024 * 1024
	turnstileErrorContentType = "application/json"
	turnstileFailedBody       = `{"success":false,"error":{"code":"TURNSTILE_FAILED","message":"the human check was not passed or has expired, do it again"}}`
	turnstileUnavailableBody  = `{"success":false,"error":{"code":"SERVICE_UNAVAILABLE","message":"the human check is not working right now, try again later"}}`
)

type TurnstileVerifier interface {
	Verify(ctx context.Context, token, fingerprint string) error
}

func TurnstileVerify(v TurnstileVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			err := v.Verify(
				ctx,
				extractTurnstileToken(r),
				ExtractFingerprint(r),
			)
			switch {
			case err == nil:
				next.ServeHTTP(w, r)
			case errors.Is(err, turnstile.ErrEmptyToken),
				errors.Is(err, turnstile.ErrVerifyFailed):
				refuseTurnstile(w, http.StatusBadRequest, turnstileFailedBody)
			default:
				GetLogger(ctx).WarnContext(ctx, "turnstile check unavailable",
					"error", err)
				refuseTurnstile(
					w,
					http.StatusServiceUnavailable,
					turnstileUnavailableBody,
				)
			}
		})
	}
}

func refuseTurnstile(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", turnstileErrorContentType)
	w.WriteHeader(status)
	if _, err := io.WriteString(w, body); err != nil {
		slog.Warn("write turnstile response", "error", err)
	}
}

func extractTurnstileToken(r *http.Request) string {
	if v := r.Header.Get(turnstileHeaderName); v != "" {
		return v
	}
	if r.Body == nil {
		return ""
	}
	limited := io.LimitReader(r.Body, turnstileMaxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		return ""
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return ""
	}
	if s, ok := m[turnstileBodyFieldName].(string); ok {
		return s
	}
	return ""
}
