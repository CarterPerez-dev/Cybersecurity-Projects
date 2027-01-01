/*
©AngelaMos | 2026
service.go

Manages the notification channels of the users and sends messages through them

Webhook URLs and bot tokens are encrypted before they are stored, and only
decrypted to use them. A channel whose service refuses it is marked as invalid
until a message gets through again. A bot is linked to the chat that sends it
/start with the code from the settings page. When it is removed or replaced, its
webhook at Telegram is deleted as well, because that needs its token, which is
gone afterwards. The changes of a user to their bot are made one by one, in the
order in which they came, so that the last one counts at Telegram, too.

Connects to:
  handler.go - calls it for the routes
  bridge.go - sends the alerts through it
  turns.go - makes a change to a bot wait for the one before it
  repository.go - stores channels and bots
  crypto.go, sender.go, webhook.go - encrypt secrets, send messages, check URLs
  main.go - creates it if there is a usable key
*/

package notifications

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const (
	linkCommand   = "/start"
	linkCodeBytes = 16
)

type Service struct {
	repo       Repository
	enc        *Encryptor
	sender     *Sender
	publicURL  string
	logger     *slog.Logger
	botChanges *turns
}

func NewService(
	repo Repository,
	enc *Encryptor,
	sender *Sender,
	publicURL string,
	logger *slog.Logger,
) *Service {
	return &Service{
		repo:       repo,
		enc:        enc,
		sender:     sender,
		publicURL:  publicURL,
		logger:     logger,
		botChanges: newTurns(),
	}
}

func (s *Service) ListChannels(
	ctx context.Context,
	userID string,
) (*ChannelListResponse, error) {
	channels, err := s.repo.ListChannels(ctx, userID)
	if err != nil {
		return nil, err
	}

	resp := &ChannelListResponse{
		Channels: make([]ChannelResponse, 0, len(channels)),
	}

	for _, ch := range channels {
		resp.Channels = append(resp.Channels, ChannelResponse{
			ID:        ch.ID,
			Type:      ch.Type,
			Label:     ch.Label,
			Invalid:   ch.Invalid,
			CreatedAt: ch.CreatedAt,
		})
	}

	tw, err := s.repo.GetTelegramWebhook(ctx, userID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}

	if tw != nil {
		resp.Telegram = s.telegramStatus(tw)
	}

	return resp, nil
}

func (s *Service) telegramStatus(tw *TelegramWebhook) TelegramStatusResponse {
	return TelegramStatusResponse{
		Configured:  true,
		Linked:      tw.IsLinked(),
		PendingLink: tw.PendingLink,
		Invalid:     tw.Invalid,
		LinkCode:    tw.LinkCode,
		WebhookURL:  s.webhookURL(tw.WebhookUUID),
		CreatedAt:   tw.CreatedAt,
	}
}

func (s *Service) CreateChannel(
	ctx context.Context,
	userID string,
	req CreateChannelRequest,
) (*ChannelResponse, error) {
	if err := validateWebhookURL(req.Type, req.WebhookURL); err != nil {
		return nil, err
	}
	cfg := webhookChannelConfig{WebhookURL: req.WebhookURL}

	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal channel config: %w", err)
	}

	enc, nonce, err := s.enc.Encrypt(raw)
	if err != nil {
		return nil, fmt.Errorf("encrypt channel config: %w", err)
	}

	ch := &Channel{
		ID:        uuid.New().String(),
		UserID:    userID,
		Type:      req.Type,
		Label:     req.Label,
		ConfigEnc: enc,
		Nonce:     nonce,
	}

	if err := s.repo.CreateChannel(ctx, ch); err != nil {
		return nil, err
	}

	return &ChannelResponse{
		ID:        ch.ID,
		Type:      ch.Type,
		Label:     ch.Label,
		Invalid:   ch.Invalid,
		CreatedAt: ch.CreatedAt,
	}, nil
}

func (s *Service) DeleteChannel(
	ctx context.Context,
	id, userID string,
) error {
	return s.repo.DeleteChannel(ctx, id, userID)
}

func (s *Service) TestChannel(
	ctx context.Context,
	id, userID string,
) error {
	return s.sendToChannel(ctx, id, userID, testMessage)
}

func (s *Service) sendToChannel(
	ctx context.Context,
	id, userID, text string,
) error {
	ch, err := s.repo.GetChannel(ctx, id, userID)
	if err != nil {
		return err
	}

	raw, err := s.enc.Decrypt(ch.ConfigEnc, ch.Nonce)
	if err != nil {
		return fmt.Errorf("decrypt channel config: %w", err)
	}

	var cfg webhookChannelConfig
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("unmarshal channel config: %w", err)
	}

	switch ch.Type {
	case ChannelTypeSlack:
		err = s.sender.SendSlack(ctx, cfg.WebhookURL, text)
	case ChannelTypeDiscord:
		err = s.sender.SendDiscord(ctx, cfg.WebhookURL, text)
	default:
		return fmt.Errorf("unsupported channel type: %s", ch.Type)
	}
	s.updateInvalid(ch.Invalid, err, func(invalid bool) error {
		return s.repo.SetChannelInvalid(ctx, ch.ID, invalid)
	})
	return err
}

func (s *Service) updateInvalid(
	invalid bool,
	sendErr error,
	save func(invalid bool) error,
) {
	refused := isRefusal(sendErr)
	if refused == invalid || (sendErr != nil && !refused) {
		return
	}
	if err := save(refused); err != nil {
		s.logger.Warn("failed to update a notification channel",
			"invalid", refused, "error", err)
	}
}

func (s *Service) RegisterTelegram(
	ctx context.Context,
	userID string,
	req RegisterTelegramRequest,
) (*RegisterTelegramResponse, error) {
	encToken, nonce, err := s.enc.Encrypt([]byte(req.BotToken))
	if err != nil {
		return nil, fmt.Errorf("encrypt bot token: %w", err)
	}

	webhookUUID := uuid.New().String()
	secretToken, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("generate secret token: %w", err)
	}
	linkCode, err := randomHex(linkCodeBytes)
	if err != nil {
		return nil, fmt.Errorf("generate link code: %w", err)
	}

	tw := &TelegramWebhook{
		UserID:        userID,
		WebhookUUID:   webhookUUID,
		SecretToken:   secretToken,
		BotTokenEnc:   encToken,
		BotTokenNonce: nonce,
		PendingLink:   true,
		LinkCode:      &linkCode,
	}

	end, err := s.botChanges.take(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer end()

	replaced, err := s.repo.GetTelegramWebhook(ctx, userID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	if err := s.repo.UpsertTelegramWebhook(ctx, tw); err != nil {
		return nil, err
	}

	wURL := s.webhookURL(webhookUUID)

	webhookRegistered := true
	if err := s.sender.SetTelegramWebhook(
		ctx, req.BotToken, wURL, secretToken,
	); err != nil {
		webhookRegistered = false
		s.logger.Warn(
			"failed to auto-register telegram webhook",
			"error", err,
			"webhook_url", wURL,
		)
	}
	if replaced != nil {
		s.deleteWebhookOf(ctx, replaced)
	}

	return &RegisterTelegramResponse{
		WebhookURL:        wURL,
		WebhookRegistered: webhookRegistered,
		LinkCode:          linkCode,
	}, nil
}

func (s *Service) GetTelegramStatus(
	ctx context.Context,
	userID string,
) (*TelegramStatusResponse, error) {
	tw, err := s.repo.GetTelegramWebhook(ctx, userID)
	if errors.Is(err, core.ErrNotFound) {
		return &TelegramStatusResponse{Configured: false}, nil
	}
	if err != nil {
		return nil, err
	}

	status := s.telegramStatus(tw)
	return &status, nil
}

func (s *Service) UnlinkTelegram(ctx context.Context, userID string) error {
	end, err := s.botChanges.take(ctx, userID)
	if err != nil {
		return err
	}
	defer end()

	removed, err := s.repo.DeleteTelegramWebhook(ctx, userID)
	if err != nil {
		return err
	}
	s.deleteWebhookOf(ctx, removed)
	return nil
}

func (s *Service) deleteWebhookOf(ctx context.Context, gone *TelegramWebhook) {
	botToken, err := s.enc.Decrypt(gone.BotTokenEnc, gone.BotTokenNonce)
	if err == nil {
		err = s.sender.DeleteTelegramWebhook(
			ctx, string(botToken), gone.WebhookUUID)
	}
	if err != nil {
		s.logger.Warn("failed to delete telegram webhook", "error", err)
	}
}

func (s *Service) TestTelegram(ctx context.Context, userID string) error {
	return s.sendToTelegram(ctx, userID, testMessage)
}

func (s *Service) sendToTelegram(
	ctx context.Context,
	userID, text string,
) error {
	tw, err := s.repo.GetTelegramWebhook(ctx, userID)
	if errors.Is(err, core.ErrNotFound) {
		return fmt.Errorf(
			"no telegram channel configured: %w",
			core.ErrNotFound,
		)
	}
	if err != nil {
		return err
	}

	if !tw.IsLinked() {
		return core.ValidationError(
			"telegram not linked yet: send the link code to your bot first",
		)
	}

	botToken, err := s.enc.Decrypt(tw.BotTokenEnc, tw.BotTokenNonce)
	if err != nil {
		return fmt.Errorf("decrypt bot token: %w", err)
	}

	err = s.sender.SendTelegram(ctx, string(botToken), *tw.ChatID, text)
	s.updateInvalid(tw.Invalid, err, func(invalid bool) error {
		return s.repo.SetTelegramInvalid(ctx, tw.WebhookUUID, invalid)
	})
	return err
}

func (s *Service) HandleTelegramUpdate(
	ctx context.Context,
	webhookUUID, secretToken string,
	update telegramUpdate,
) (linked bool, err error) {
	tw, err := s.repo.GetTelegramWebhookByUUID(ctx, webhookUUID)
	if err != nil {
		return false, err
	}

	if subtle.ConstantTimeCompare(
		[]byte(tw.SecretToken),
		[]byte(secretToken),
	) != 1 {
		return false, core.ErrForbidden
	}

	if update.Message == nil {
		return false, nil
	}
	code, ok := parseLinkCode(update.Message.Text)
	if !ok {
		return false, nil
	}
	return s.repo.LinkTelegramChat(
		ctx,
		webhookUUID,
		code,
		update.Message.Chat.ID,
	)
}

func parseLinkCode(text string) (string, bool) {
	command, code, found := strings.Cut(strings.TrimSpace(text), " ")
	command, _, _ = strings.Cut(command, "@")
	return strings.TrimSpace(code), found && command == linkCommand
}

func (s *Service) webhookURL(webhookUUID string) string {
	return fmt.Sprintf(
		"%s/api/v1/notifications/telegram/webhook/%s",
		s.publicURL,
		webhookUUID,
	)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
