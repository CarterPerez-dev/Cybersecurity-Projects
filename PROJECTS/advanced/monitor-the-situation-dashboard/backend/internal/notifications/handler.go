/*
©AngelaMos | 2026
handler.go

HTTP API for the notification channels of a user, and the webhook of Telegram

If the Service is nil, because the encryption key is missing or invalid, every
route answers a signed-in user with 503 and NOTIFICATIONS_DISABLED. A change to
a Telegram bot goes on when its client leaves, or the bot would be gone here and
not at Telegram. A test message that does not get through is answered with 424
and the reason. With a 502 nobody would see the reason, because Cloudflare
replaces it with a page of its own.

Telegram calls its webhook without a login and proves itself with a secret
token. After the right link code, the answer is a message, which Telegram then
sends to the chat. For a bot that is gone it is a 410. When Telegram has got
nothing else for 23 hours, it deletes the webhook.

Connects to:
  service.go - does the work behind every route
  deadline.go (middleware) - RunToEnd() goes on without the client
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
		validator: core.NewValidator(),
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

			r.With(middleware.RunToEnd).Post("/telegram", h.RegisterTelegram)
			r.With(middleware.RunToEnd).Delete("/telegram", h.UnlinkTelegram)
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
	id, err := core.PathID(r, "id")
	if err != nil {
		core.NotFound(w, "channel")
		return
	}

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
	id, err := core.PathID(r, "id")
	if err != nil {
		core.NotFound(w, "channel")
		return
	}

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
		http.StatusFailedDependency,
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
	webhookUUID, err := core.PathID(r, "uuid")
	if err != nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	secretToken := r.Header.Get(headerTelegramSecret)

	var update telegramUpdate
	if err = json.NewDecoder(r.Body).Decode(&update); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	linked, err := h.service.HandleTelegramUpdate(
		r.Context(), webhookUUID, secretToken, update,
	)
	switch {
	case errors.Is(err, core.ErrNotFound):
		w.WriteHeader(http.StatusGone)
	case errors.Is(err, core.ErrForbidden):
		w.WriteHeader(http.StatusUnauthorized)
	case err != nil:
		core.InternalServerError(w, err)
	case linked:
		replyInTheChat(w, update.Message.Chat.ID, linkedMessage)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func replyInTheChat(w http.ResponseWriter, chatID int64, text string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(telegramReply{
		Method: methodSendMessage, ChatID: chatID, Text: text,
	})
}
