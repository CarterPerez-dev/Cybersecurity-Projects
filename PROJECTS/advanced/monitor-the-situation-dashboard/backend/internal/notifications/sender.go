/*
©AngelaMos | 2026
sender.go

HTTP client that sends messages to Slack, Discord and Telegram

Every webhook URL is checked again before the request, and redirects are not
followed. The text is escaped for Slack and mentions nobody on Discord. Errors
leave out the URL they are about, because the URL is the secret.

Key exports:
  Sender, NewSender - Sends messages, and sets or deletes the webhook of a bot
  StatusError, ErrUnreachable - An answer that is not a 2xx, or no answer

Connects to:
  service.go - sends through it and marks channels after a refusal
  bridge.go - isTemporary() says whether a retry makes sense
  handler.go - turns both errors into the answer to a test
  webhook.go - validateWebhookURL() checks each URL
*/

package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	telegramAPIBase = "https://api.telegram.org"
	senderTimeout   = 10 * time.Second
	testMessage     = "Monitor the Situation — test notification. Channel configured successfully."
	fieldText       = "text"
	fieldContent    = "content"
)

var ErrUnreachable = errors.New("the service could not be reached")

type StatusError struct {
	Service string
	Code    int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s answered with status %d", e.Service, e.Code)
}

func isTemporary(err error) bool {
	var status *StatusError
	if errors.As(err, &status) {
		return status.Code == http.StatusTooManyRequests ||
			status.Code >= http.StatusInternalServerError
	}
	return errors.Is(err, ErrUnreachable)
}

var refusals = map[string][]int{
	ChannelTypeSlack:    {http.StatusNotFound, http.StatusGone},
	ChannelTypeDiscord:  {http.StatusUnauthorized, http.StatusNotFound},
	ChannelTypeTelegram: {http.StatusUnauthorized, http.StatusForbidden},
}

func isRefusal(err error) bool {
	var status *StatusError
	return errors.As(err, &status) &&
		slices.Contains(refusals[status.Service], status.Code)
}

type SenderConfig struct {
	Transport http.RoundTripper
}

type Sender struct {
	client *http.Client
}

func NewSender(cfg SenderConfig) *Sender {
	return &Sender{
		client: &http.Client{
			Timeout:   senderTimeout,
			Transport: cfg.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *Sender) SendSlack(ctx context.Context, webhookURL, text string) error {
	return s.postWebhook(
		ctx,
		ChannelTypeSlack,
		webhookURL,
		map[string]any{fieldText: slackEscaper.Replace(text)},
	)
}

func (s *Sender) SendDiscord(
	ctx context.Context,
	webhookURL, text string,
) error {
	return s.postWebhook(
		ctx,
		ChannelTypeDiscord,
		webhookURL,
		map[string]any{
			fieldContent:       text,
			"allowed_mentions": map[string]any{"parse": []string{}},
		},
	)
}

func (s *Sender) SendTelegram(
	ctx context.Context,
	botToken string,
	chatID int64,
	text string,
) error {
	return s.callTelegram(ctx, botToken, "sendMessage", map[string]any{
		"chat_id": chatID,
		fieldText: text,
	})
}

func (s *Sender) SetTelegramWebhook(
	ctx context.Context,
	botToken, webhookURL, secretToken string,
) error {
	return s.callTelegram(ctx, botToken, "setWebhook", map[string]any{
		"url":                  webhookURL,
		"secret_token":         secretToken,
		"allowed_updates":      []string{"message"},
		"drop_pending_updates": true,
	})
}

func (s *Sender) DeleteTelegramWebhook(
	ctx context.Context,
	botToken string,
) error {
	return s.callTelegram(ctx, botToken, "deleteWebhook", map[string]any{})
}

func (s *Sender) callTelegram(
	ctx context.Context,
	botToken, method string,
	body map[string]any,
) error {
	return s.post(
		ctx,
		ChannelTypeTelegram,
		fmt.Sprintf("%s/bot%s/%s", telegramAPIBase, botToken, method),
		body,
	)
}

func (s *Sender) postWebhook(
	ctx context.Context,
	channelType, webhookURL string,
	body map[string]any,
) error {
	if err := validateWebhookURL(channelType, webhookURL); err != nil {
		return err
	}
	return s.post(ctx, channelType, webhookURL, body)
}

func (s *Sender) post(
	ctx context.Context,
	service, target string,
	body any,
) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal %s payload: %w", service, err)
	}
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, target, bytes.NewReader(payload),
	)
	if err != nil {
		return fmt.Errorf("create %s request: %w", service, withoutURL(err))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf(
			"%s: %w: %w",
			service,
			ErrUnreachable,
			withoutURL(err),
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{Service: service, Code: resp.StatusCode}
	}
	return nil
}

func withoutURL(err error) error {
	var failure *url.Error
	if errors.As(err, &failure) {
		return failure.Err
	}
	return err
}
