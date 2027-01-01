/*
©AngelaMos | 2026
handler.go

HTTP API for the notification channels of a user, and the webhook of Telegram

If the Service is nil, because the encryption key is missing or invalid, every
route answers a signed-in user with 503 and NOTIFICATIONS_DISABLED. Telegram
calls its webhook without a login and proves itself with a secret token. A test
message that does not get through is answered with 502 and the reason.

Connects to:
  service.go - does the work behind every route
  sender.go - StatusError and ErrUnreachable are the reasons of a failed test
  main.go - passes nil if there is no usable key
  useNotifications.ts - calls the routes from the frontend
*/

package notifications

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

const headerTelegramSecret = "X-Telegram-Bot-Api-Secret-Token"

var ErrDisabled = errors.New(
	"NOTIFICATION_ENCRYPTION_KEY is missing or invalid",
)

type Handler struct {
	service   *Service
	validator *validator.Validate
}

func NewHandler(service *Service) *Handler {
	return &Handler{
		service:   service,
		validator: validator.New(validator.WithRequiredStructEnabled()),
	}
}

func (h *Handler) RegisterRoutes(
	r chi.Router,
	authenticator func(http.Handler) http.Handler,
) {
	r.Route("/notifications", func(r chi.Router) {
		if h.service == nil {
			r.With(authenticator).HandleFunc("/*", writeDisabled)
			return
		}

		r.Post(
			"/telegram/webhook/{uuid}",
			h.HandleTelegramUpdate,
		)

		r.Group(func(r chi.Router) {
			r.Use(authenticator)

			r.Get("/channels", h.ListChannels)
			r.Post("/channels", h.CreateChannel)
			r.Delete("/channels/{id}", h.DeleteChannel)
			r.Post("/channels/{id}/test", h.TestChannel)

			r.Post("/telegram", h.RegisterTelegram)
			r.Delete("/telegram", h.UnlinkTelegram)
			r.Post("/telegram/test", h.TestTelegram)
			r.Get("/telegram/status", h.GetTelegramStatus)
		})
	})
}

func writeDisabled(w http.ResponseWriter, _ *http.Request) {
	core.JSONError(w, core.NewAppError(
		ErrDisabled,
		"notifications are disabled: "+ErrDisabled.Error(),
		http.StatusServiceUnavailable,
		"NOTIFICATIONS_DISABLED",
	))
}

func (h *Handler) ListChannels(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	resp, err := h.service.ListChannels(r.Context(), userID)
	if err != nil {
		core.InternalServerError(w, err)
		return
	}

	core.OK(w, resp)
}

func (h *Handler) CreateChannel(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	var req CreateChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		core.BadRequest(w, "invalid request body")
		return
	}

	if err := h.validator.Struct(req); err != nil {
		core.BadRequest(w, core.FormatValidationError(err))
		return
	}

	ch, err := h.service.CreateChannel(r.Context(), userID, req)
	if err != nil {
		if core.IsAppError(err) {
			core.JSONError(w, err)
			return
		}
		core.InternalServerError(w, err)
		return
	}

	core.Created(w, ch)
}

func (h *Handler) DeleteChannel(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	id := chi.URLParam(r, "id")

	if err := h.service.DeleteChannel(r.Context(), id, userID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			core.NotFound(w, "channel")
			return
		}
		core.InternalServerError(w, err)
		return
	}

	core.NoContent(w)
}

func (h *Handler) TestChannel(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	id := chi.URLParam(r, "id")

	if err := h.service.TestChannel(r.Context(), id, userID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			core.NotFound(w, "channel")
			return
		}
		writeTestError(w, err)
		return
	}

	core.NoContent(w)
}

func writeTestError(w http.ResponseWriter, err error) {
	var reason error
	var status *StatusError
	switch {
	case core.IsAppError(err):
		core.JSONError(w, err)
		return
	case errors.As(err, &status):
		reason = status
	case errors.Is(err, ErrUnreachable):
		reason = ErrUnreachable
	default:
		core.InternalServerError(w, err)
		return
	}
	core.JSONError(w, core.NewAppError(
		err,
		reason.Error(),
		http.StatusBadGateway,
		"NOTIFICATION_FAILED",
	))
}

func (h *Handler) RegisterTelegram(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	var req RegisterTelegramRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		core.BadRequest(w, "invalid request body")
		return
	}

	if err := h.validator.Struct(req); err != nil {
		core.BadRequest(w, core.FormatValidationError(err))
		return
	}

	resp, err := h.service.RegisterTelegram(r.Context(), userID, req)
	if err != nil {
		core.InternalServerError(w, err)
		return
	}

	core.Created(w, resp)
}

func (h *Handler) UnlinkTelegram(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	if err := h.service.UnlinkTelegram(r.Context(), userID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			core.NotFound(w, "telegram channel")
			return
		}
		core.InternalServerError(w, err)
		return
	}

	core.NoContent(w)
}

func (h *Handler) TestTelegram(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	if err := h.service.TestTelegram(r.Context(), userID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			core.NotFound(w, "telegram channel")
			return
		}
		writeTestError(w, err)
		return
	}

	core.NoContent(w)
}

func (h *Handler) GetTelegramStatus(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	status, err := h.service.GetTelegramStatus(r.Context(), userID)
	if err != nil {
		core.InternalServerError(w, err)
		return
	}

	core.OK(w, status)
}

func (h *Handler) HandleTelegramUpdate(
	w http.ResponseWriter,
	r *http.Request,
) {
	webhookUUID := chi.URLParam(r, "uuid")
	secretToken := r.Header.Get(headerTelegramSecret)

	var update telegramUpdate
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if err := h.service.HandleTelegramUpdate(
		r.Context(), webhookUUID, secretToken, update,
	); err != nil {
		if errors.Is(err, core.ErrNotFound) ||
			errors.Is(err, core.ErrForbidden) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}
