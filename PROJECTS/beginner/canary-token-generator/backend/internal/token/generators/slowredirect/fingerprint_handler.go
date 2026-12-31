/*
©AngelaMos | 2026
fingerprint_handler.go

Handler that adds a posted fingerprint to the event of the visit

The backend does not use it. Its route is answered by HandleFingerprint in
handler.go of the token package, which only takes JSON objects of up to 8 KB.
This one takes any JSON of up to 64 KB, hands it on with a window of 30 seconds,
and always answers 204.

Key exports:
  FingerprintHandler, NewFingerprintHandler - The handler
  FingerprintAttacher - What finds the event and writes to it

Connects to:
  repository.go (event) - implements FingerprintAttacher
  fingerprint_handler_test.go - creates the handler, and nobody else does
*/

package slowredirect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

const (
	fingerprintWindow     = 30 * time.Second
	fingerprintMaxBytes   = 64 * 1024
	urlParamTokenID       = "id"
	headerContentType     = "Content-Type"
	contentTypeJSONPrefix = "application/json"
)

type FingerprintAttacher interface {
	AttachFingerprint(
		ctx context.Context,
		tokenID, sourceIP string,
		fingerprint json.RawMessage,
		sentAt time.Time,
		window time.Duration,
	) error
}

type FingerprintHandler struct {
	attacher FingerprintAttacher
	window   time.Duration
}

func NewFingerprintHandler(a FingerprintAttacher) *FingerprintHandler {
	return &FingerprintHandler{
		attacher: a,
		window:   fingerprintWindow,
	}
}

func (h *FingerprintHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	tokenID := chi.URLParam(r, urlParamTokenID)
	if tokenID == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if !strings.HasPrefix(
		strings.ToLower(r.Header.Get(headerContentType)),
		contentTypeJSONPrefix,
	) {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, fingerprintMaxBytes))
	if err != nil || len(body) == 0 || !json.Valid(body) {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if err := h.attacher.AttachFingerprint(
		ctx,
		tokenID,
		middleware.RealIP(r),
		json.RawMessage(body),
		time.Now(),
		h.window,
	); err != nil && !errors.Is(err, event.ErrNotFound) {
		slog.WarnContext(ctx, "attach fingerprint failed",
			"token_id", tokenID,
			"error", err,
		)
	}
	w.WriteHeader(http.StatusNoContent)
}
