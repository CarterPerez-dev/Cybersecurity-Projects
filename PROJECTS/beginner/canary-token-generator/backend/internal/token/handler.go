/*
©AngelaMos | 2026
handler.go

HTTP handlers for new tokens, for the manage page and for hits

Hits come in with any method, on /c/{id}, /k/{id} and the paths below them.
HandleTrigger stores the event before it answers, also if the client has hung
up. An unknown ID gets the 1x1 GIF, and under /k/ every ID gets the answer of
the kubeconfig generator. If Postgres does not say within five seconds whether
the ID exists, the answer is the same, and the hit is looked up again later. The
API answers 503 then. Only tests use RegisterAPIRoutes: main.go mounts GetTypes
and CreateToken itself, the second behind rate limits and Turnstile.

Key exports:
  Handler, NewHandler - All handlers of the token package
  EventRecorder, EventQuery, FingerprintRecorder, DedupCounter - Access to hits
  FindHit - Looks up a token and makes the event for a hit on it

Connects to:
  main.go (canary) - creates the handler and mounts its routes
  service.go - creates, finds and deletes tokens
  repository.go (event), service.go (event) - read what the manage page shows
  database.go - CanWorkLater() decides between 500 and 503
  pixel.go - PixelResponse() is the answer when no generator has one
  token.ts - artifactSchema has to change together with ArtifactJSON
*/

package token

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

const (
	urlParamTokenID = "id"
	urlParamLinkID  = "link_id"

	headerContentType = "Content-Type"
	contentTypeJSON   = "application/json"

	errorCodeValidation     = "VALIDATION_ERROR"
	errorCodeBadJSON        = "BAD_JSON"
	errorCodeInternalError  = "INTERNAL_ERROR"
	errorCodeUnknownType    = "UNKNOWN_TYPE"
	errorCodeGenerateFailed = "GENERATE_FAILED"
	errorCodeNotFound       = "NOT_FOUND"
	errorCodeBadCursor      = "BAD_CURSOR"
	errorCodeUnavailable    = "SERVICE_UNAVAILABLE"

	respMessageValidation     = "request validation failed"
	respMessageBadJSON        = "invalid JSON body"
	respMessageInternalError  = "internal server error"
	respMessageGenerateFailed = "artifact generation failed"
	respMessageUnknownType    = "unknown token type"
	respMessageNotFound       = "not found"
	respMessageBadCursor      = "invalid cursor"
	respMessageDatabaseAway   = "the database does not answer, try again later"
	respMessageWebhookRefused = "webhook_url must be a complete http or " +
		"https address, without credentials, with a % only in codes such " +
		"as %20, and on a host that resolves to a public address. " +
		"A self-hosted server can allow private addresses with " +
		"WEBHOOK_ALLOW_PRIVATE_HOSTS=true."
	respMessageDestinationURL = "destination_url must begin with http:// " +
		"or https://"
	respMessageIncludeKeys = "include_keys must name at least one of aws, " +
		"stripe, github and db"
	respMessageUnstorableValue = "a field holds a character or a number " +
		"the database cannot store, for example a NUL character"

	fieldWebhookURL     = "webhook_url"
	fieldDestinationURL = "metadata." + metadataDestinationURL
	fieldIncludeKeys    = "metadata." + metadataIncludeKeys

	kubeconfigPathPrefix = "/k/"

	createTokenBodyMaxBytes = 64 * 1024
	fingerprintBodyMaxBytes = 8 * 1024

	storeTimeout = 5 * time.Second

	manageDefaultPageSize = 20
	manageMaxPageSize     = 100

	queryParamCursor = "cursor"
	queryParamLimit  = "limit"
)

type FindHit func(ctx context.Context) (*Token, *event.Event, error)

type EventRecorder interface {
	Record(ctx context.Context, t *Token, evt *event.Event) error
	RecordLater(tokenID, sourceIP string, at time.Time, find FindHit)
}

type FingerprintRecorder interface {
	AttachFingerprint(
		ctx context.Context,
		tokenID, sourceIP string,
		fingerprint json.RawMessage,
	) error
}

type EventQuery interface {
	ListByToken(
		ctx context.Context,
		tokenID string,
		opts event.ListOptions,
	) (event.ListResult, error)
	CountByToken(ctx context.Context, tokenID string) (int64, error)
}

type DedupCounter interface {
	CountActiveDedup(ctx context.Context, tokenID string) (int64, error)
}

type Handler struct {
	svc                 *Service
	events              EventRecorder
	fingerprintRecorder FingerprintRecorder
	eventQuery          EventQuery
	dedupCounter        DedupCounter
	logger              *slog.Logger
	disabled            map[Type]string
}

func NewHandler(
	svc *Service,
	events EventRecorder,
	fingerprint FingerprintRecorder,
	eventQuery EventQuery,
	dedupCounter DedupCounter,
	logger *slog.Logger,
	disabled map[Type]string,
) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		svc:                 svc,
		events:              events,
		fingerprintRecorder: fingerprint,
		eventQuery:          eventQuery,
		dedupCounter:        dedupCounter,
		logger:              logger,
		disabled:            disabled,
	}
}

func (h *Handler) RegisterAPIRoutes(r chi.Router) {
	r.Get("/tokens/types", h.GetTypes)
	r.Post("/tokens", h.CreateToken)
}

func (h *Handler) RegisterManageRoutes(r chi.Router) {
	r.Get("/m/{"+urlParamLinkID+"}", h.GetManage)
	r.Delete("/m/{"+urlParamLinkID+"}", h.DeleteManage)
}

func (h *Handler) RegisterTriggerRoutes(r chi.Router) {
	r.HandleFunc("/c/{"+urlParamTokenID+"}", h.HandleTrigger)
	r.HandleFunc("/c/{"+urlParamTokenID+"}/*", h.HandleTrigger)
	r.Post("/c/{"+urlParamTokenID+"}/fingerprint", h.HandleFingerprint)
	r.HandleFunc("/k/{"+urlParamTokenID+"}", h.HandleTrigger)
	r.HandleFunc("/k/{"+urlParamTokenID+"}/*", h.HandleTrigger)
}

func (h *Handler) GetTypes(w http.ResponseWriter, _ *http.Request) {
	h.writeJSON(w, http.StatusOK, envelopeData(TypeDescriptors(h.disabled)))
}

func (h *Handler) CreateToken(w http.ResponseWriter, r *http.Request) {
	limited := http.MaxBytesReader(w, r.Body, createTokenBodyMaxBytes)
	var req CreateRequest
	if err := json.NewDecoder(limited).Decode(&req); err != nil {
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeBadJSON, respMessageBadJSON,
		))
		return
	}
	if reason, isDisabled := h.disabled[req.Type]; isDisabled {
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeValidation, reason,
		))
		return
	}

	fp := middleware.ExtractFingerprint(r)
	ip := middleware.RealIP(r)

	tok, art, err := h.svc.Create(r.Context(), req, fp, ip)
	if err != nil {
		h.writeCreateError(w, r, err)
		return
	}

	resp := tok.ToResponse(
		h.svc.TriggerURL(tok.ID),
		h.svc.ManageURL(tok.ManageID),
	)
	h.writeJSON(w, http.StatusCreated, envelopeData(map[string]any{
		"token":    resp,
		"artifact": artifactToJSON(art),
	}))
}

func (h *Handler) HandleTrigger(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimRight(chi.URLParam(r, urlParamTokenID), "_")
	if id == "" {
		http.NotFound(w, r)
		return
	}
	came := time.Now().UTC()
	ctx, cancel := outliveClient(r)
	defer cancel()

	tok, err := h.svc.GetByID(ctx, id)
	if err != nil {
		h.logger.WarnContext(ctx, "trigger lookup failed",
			"token_id", id, "error", err)
		if core.CanWorkLater(err) {
			h.recordLater(id, came, r)
		}
	}

	evt, resp := h.answer(ctx, id, tok, r)
	if evt != nil && h.events != nil {
		evt.TriggeredAt = came
		if recErr := h.events.Record(ctx, tok, evt); recErr != nil {
			h.logger.WarnContext(ctx, "record event failed",
				"error", recErr, "token_id", id)
		}
	}

	h.writeTriggerResponse(w, r, resp)
}

func outliveClient(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(
		context.WithoutCancel(r.Context()),
		storeTimeout,
	)
}

func (h *Handler) recordLater(id string, came time.Time, r *http.Request) {
	if h.events == nil {
		return
	}
	visit := r.Clone(context.Background())
	visit.Body = http.NoBody
	h.events.RecordLater(id, middleware.RealIP(r), came, func(
		ctx context.Context,
	) (*Token, *event.Event, error) {
		tok, err := h.svc.GetByID(ctx, id)
		if err != nil || tok == nil {
			return nil, nil, err
		}
		evt, _ := h.answer(ctx, id, tok, visit)
		return tok, evt, nil
	})
}

func (h *Handler) answer(
	ctx context.Context,
	id string,
	tok *Token,
	r *http.Request,
) (*event.Event, *TriggerResponse) {
	gen, ok := h.resolveGenerator(tok, r)
	if !ok {
		return nil, PixelResponse()
	}
	evt, resp, err := gen.Trigger(ctx, tok, r)
	if err != nil {
		h.logger.WarnContext(ctx, "trigger generator failed",
			"error", err, "token_id", id)
		return nil, PixelResponse()
	}
	return evt, resp
}

func linkIDFrom(r *http.Request) (string, bool) {
	id, err := uuid.Parse(chi.URLParam(r, urlParamLinkID))
	return id.String(), err == nil
}

func (h *Handler) GetManage(w http.ResponseWriter, r *http.Request) {
	linkID, ok := linkIDFrom(r)
	if !ok {
		h.writeJSON(w, http.StatusNotFound, envelopeError(
			errorCodeNotFound, respMessageNotFound,
		))
		return
	}

	cursor, err := parseCursor(r.URL.Query().Get(queryParamCursor))
	if err != nil {
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeBadCursor, respMessageBadCursor,
		))
		return
	}
	limit := parseLimit(r.URL.Query().Get(queryParamLimit))

	tok, err := h.svc.GetByLinkID(r.Context(), linkID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "manage: get by link id",
			"error", err)
		h.writeFailure(w, err)
		return
	}
	if tok == nil {
		h.writeJSON(w, http.StatusNotFound, envelopeError(
			errorCodeNotFound, respMessageNotFound,
		))
		return
	}

	resp, err := h.manageResponse(
		r.Context(),
		tok,
		event.ListOptions{Cursor: cursor, Limit: limit},
	)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "manage: read events",
			"error", err, "token_id", tok.ID)
		h.writeFailure(w, err)
		return
	}
	resp.Token.CanDelete = tok.ManageID == linkID
	h.writeJSON(w, http.StatusOK, envelopeData(resp))
}

func (h *Handler) DeleteManage(w http.ResponseWriter, r *http.Request) {
	manageID, ok := linkIDFrom(r)
	if !ok {
		h.writeJSON(w, http.StatusNotFound, envelopeError(
			errorCodeNotFound, respMessageNotFound,
		))
		return
	}

	if err := h.svc.DeleteByManageID(r.Context(), manageID); err != nil {
		if errors.Is(err, ErrNotFound) {
			h.writeJSON(w, http.StatusNotFound, envelopeError(
				errorCodeNotFound, respMessageNotFound,
			))
			return
		}
		h.logger.ErrorContext(r.Context(), "manage: delete", "error", err)
		h.writeFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) manageResponse(
	ctx context.Context,
	tok *Token,
	opts event.ListOptions,
) (ManageResponse, error) {
	resp := ManageResponse{
		Token: tok.ToManageView(h.svc.TriggerURL(tok.ID)),
	}
	if h.eventQuery == nil {
		return resp, nil
	}
	list, err := h.eventQuery.ListByToken(ctx, tok.ID, opts)
	if err != nil {
		return ManageResponse{}, err
	}
	for i := range list.Events {
		resp.Events = append(resp.Events, list.Events[i].ToResponse())
	}
	if list.HasMore {
		resp.Page = ManagePage{
			NextCursor: list.NextCursor.String(),
			HasMore:    true,
		}
	}
	if resp.EventsTotal, err = h.eventQuery.CountByToken(
		ctx,
		tok.ID,
	); err != nil {
		return ManageResponse{}, err
	}

	if h.dedupCounter != nil {
		silenced, dErr := h.dedupCounter.CountActiveDedup(ctx, tok.ID)
		if dErr != nil {
			h.logger.WarnContext(ctx, "manage: count active dedup",
				"error", dErr, "token_id", tok.ID)
		}
		resp.EventsSilencedActive = silenced
	}
	return resp, nil
}

func parseCursor(raw string) (event.Cursor, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return event.Cursor{}, nil
	}
	return event.ParseCursor(raw)
}

func parseLimit(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return manageDefaultPageSize
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return manageDefaultPageSize
	}
	if v > manageMaxPageSize {
		return manageMaxPageSize
	}
	return v
}

func (h *Handler) HandleFingerprint(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, urlParamTokenID)
	if id == "" || h.fingerprintRecorder == nil || !isDeclaredJSON(r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	limited := http.MaxBytesReader(w, r.Body, fingerprintBodyMaxBytes)
	var raw json.RawMessage
	if err := json.NewDecoder(limited).Decode(&raw); err != nil ||
		!isFilledObject(raw) {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	ctx, cancel := outliveClient(r)
	defer cancel()
	if recErr := h.fingerprintRecorder.AttachFingerprint(
		ctx,
		id,
		middleware.RealIP(r),
		raw,
	); recErr != nil {
		h.logger.WarnContext(ctx, "attach fingerprint failed",
			"token_id", id, "error", recErr)
	}
	w.WriteHeader(http.StatusNoContent)
}

func isDeclaredJSON(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(headerContentType))
	return err == nil && mediaType == contentTypeJSON
}

func isFilledObject(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil && len(fields) > 0
}

func (h *Handler) resolveGenerator(
	tok *Token,
	r *http.Request,
) (Generator, bool) {
	if strings.HasPrefix(r.URL.Path, kubeconfigPathPrefix) {
		return h.svc.Generator(TypeKubeconfig)
	}
	if tok == nil {
		return nil, false
	}
	return h.svc.Generator(tok.Type)
}

func (h *Handler) writeCreateError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
) {
	switch {
	case errors.Is(err, ErrUnknownGeneratorType):
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeUnknownType, respMessageUnknownType,
		))
	case errors.Is(err, ErrInvalidMetadata):
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeValidation, err.Error(),
		))
	case errors.Is(err, ErrInvalidDestinationURL):
		h.refuseField(w, fieldDestinationURL, respMessageDestinationURL)
	case errors.Is(err, ErrInvalidIncludeKeys):
		h.refuseField(w, fieldIncludeKeys, respMessageIncludeKeys)
	case errors.Is(err, ErrUnstorableValue):
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeValidation, respMessageUnstorableValue,
		))
	case errors.Is(err, ErrWebhookURLRefused):
		h.logger.InfoContext(r.Context(), "create token: webhook refused",
			"error", err)
		h.refuseField(w, fieldWebhookURL, respMessageWebhookRefused)
	case errors.Is(err, ErrGenerateFailed):
		h.logger.ErrorContext(r.Context(), "create token: generator",
			"error", err)
		h.writeJSON(w, http.StatusInternalServerError, envelopeError(
			errorCodeGenerateFailed, respMessageGenerateFailed,
		))
	case errors.Is(err, ErrValidation):
		h.writeJSON(w, http.StatusBadRequest, envelopeError(
			errorCodeValidation, respMessageValidation,
		))
	default:
		h.logger.ErrorContext(r.Context(), "create token", "error", err)
		h.writeFailure(w, err)
	}
}

func (h *Handler) refuseField(w http.ResponseWriter, field, message string) {
	h.writeJSON(w, http.StatusBadRequest, envelopeFieldErrors(
		errorCodeValidation, message, map[string]string{field: message},
	))
}

func (h *Handler) writeFailure(w http.ResponseWriter, err error) {
	if core.CanWorkLater(err) {
		h.writeJSON(w, http.StatusServiceUnavailable, envelopeError(
			errorCodeUnavailable, respMessageDatabaseAway,
		))
		return
	}
	h.writeJSON(w, http.StatusInternalServerError, envelopeError(
		errorCodeInternalError, respMessageInternalError,
	))
}

func (h *Handler) writeJSON(
	w http.ResponseWriter,
	status int,
	body any,
) {
	w.Header().Set(headerContentType, contentTypeJSON)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Warn("write json response", "error", err)
	}
}

func (h *Handler) writeTriggerResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *TriggerResponse,
) {
	for k, v := range resp.ExtraHeaders {
		w.Header().Set(k, v)
	}
	if resp.ContentType != "" {
		w.Header().Set(headerContentType, resp.ContentType)
	}
	w.WriteHeader(resp.StatusCode)
	if len(resp.Body) > 0 {
		if _, err := w.Write(resp.Body); err != nil {
			h.logger.WarnContext(r.Context(), "write trigger body",
				"error", err)
		}
	}
}

func envelopeData(data any) map[string]any {
	return map[string]any{"success": true, "data": data}
}

func envelopeError(code, message string) map[string]any {
	return envelopeFieldErrors(code, message, nil)
}

func envelopeFieldErrors(
	code, message string,
	fields map[string]string,
) map[string]any {
	detail := map[string]any{"code": code, "message": message}
	if len(fields) > 0 {
		detail["fields"] = fields
	}
	return map[string]any{"success": false, "error": detail}
}

type ArtifactJSON struct {
	Kind             string `json:"kind"`
	URL              string `json:"url,omitempty"`
	DestinationURL   string `json:"destination_url,omitempty"`
	Filename         string `json:"filename,omitempty"`
	ContentType      string `json:"content_type,omitempty"`
	ContentB64       string `json:"content_b64,omitempty"`
	Content          string `json:"content,omitempty"`
	ConnectionString string `json:"connection_string,omitempty"`
}

func artifactToJSON(a Artifact) ArtifactJSON {
	out := ArtifactJSON{Kind: string(a.Kind)}
	switch a.Kind {
	case KindURL:
		out.URL = a.URL
		out.DestinationURL = a.DestinationURL
	case KindFile:
		out.Filename = a.Filename
		out.ContentType = a.ContentType
		out.ContentB64 = base64.StdEncoding.EncodeToString(a.Content)
	case KindText:
		out.Filename = a.Filename
		out.ContentType = a.ContentType
		out.Content = string(a.Content)
	case KindConnectionString:
		out.ConnectionString = a.ConnectionString
	}
	return out
}
