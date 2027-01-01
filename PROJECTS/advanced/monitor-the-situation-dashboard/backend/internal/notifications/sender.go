/*
©AngelaMos | 2026
sender.go

HTTP client that sends messages to Slack, Discord and Telegram

Every webhook URL is checked again before the request, and redirects are not
followed. Errors leave out the URL they are about, because the URL is the
secret. A message can contain text from outside, such as the title of a leak
post. It arrives as it is and cannot name a link differently or mention anybody:
Slack does not format it, and Telegram formats nothing unless it is told to. For
Discord, a backslash goes in front of every punctuation character. A link goes
into angle brackets instead, which say where it ends and turn off its preview.
Nothing in there counts as formatting. The link ends before the punctuation or
the closing bracket of the sentence that it is in, and before anything that
looks like the name of another link.

A Telegram bot has one webhook, whoever uses it. So before the Sender deletes a
webhook, it asks whether it is still the same, and it does not set another one
for that bot meanwhile. Telegram accepts one new webhook per second for each bot
and refuses the next with a 429, so that one is sent again after a second.

Key exports:
  Sender, NewSender - Sends messages, and sets or deletes the webhook of a bot
  StatusError, ErrUnreachable - An answer that is not a 2xx, or no answer

Connects to:
  service.go - sends through it and marks channels after a refusal
  bridge.go - isTemporary() says whether a retry makes sense
  handler.go - turns both errors into the answer to a test
  turns.go - makes a change to a webhook wait for the one before it
  webhook.go - validateWebhookURL() checks each URL
  message.go (alerts) - leaves room for the backslashes and the brackets
*/

package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	telegramAPIBase   = "https://api.telegram.org"
	methodSendMessage = "sendMessage"
	webhookPause      = time.Second
	senderTimeout     = 10 * time.Second
	maxAnswerBytes    = 64 << 10
	testMessage       = "Monitor the Situation — test notification. Channel configured successfully."
	linkedMessage     = "Monitor the Situation: this chat is linked and gets your alerts from now on."
	fieldText         = "text"
	fieldContent      = "content"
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
	client         *http.Client
	webhookChanges *turns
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
		webhookChanges: newTurns(),
	}
}

var (
	slackEscaper = strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;")

	urlOrPunctuation = regexp.MustCompile(
		`https?://[\pL\pN][^\s\pZ<>]*|[[:punct:]]`)

	nameOfALink = regexp.MustCompile(`(\[[^\[\]]*)?\]\(`)

	openingBrackets = map[string]string{")": "(", "]": "["}
)

func escapeForDiscord(text string) string {
	return urlOrPunctuation.ReplaceAllStringFunc(text,
		func(match string) string {
			if !strings.HasPrefix(match, "http") {
				return `\` + match
			}
			link := withoutTheEndOfTheSentence(match)
			return "<" + link + ">" + escapeForDiscord(match[len(link):])
		})
}

func withoutTheEndOfTheSentence(link string) string {
	if name := nameOfALink.FindStringIndex(link); name != nil {
		link = link[:name[0]]
	}
	for {
		shorter := strings.TrimRight(link, `.,:;"'`)
		for closing, opening := range openingBrackets {
			if strings.HasSuffix(shorter, closing) &&
				strings.Count(shorter, closing) >
					strings.Count(shorter, opening) {
				shorter = strings.TrimSuffix(shorter, closing)
			}
		}
		if shorter == link {
			return link
		}
		link = shorter
	}
}

func (s *Sender) SendSlack(ctx context.Context, webhookURL, text string) error {
	return s.postWebhook(
		ctx,
		ChannelTypeSlack,
		webhookURL,
		map[string]any{
			fieldText: slackEscaper.Replace(text),
			"mrkdwn":  false,
		},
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
			fieldContent:       escapeForDiscord(text),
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
	return s.callTelegram(ctx, botToken, methodSendMessage, map[string]any{
		"chat_id": chatID,
		fieldText: text,
	}, nil)
}

func (s *Sender) SetTelegramWebhook(
	ctx context.Context,
	botToken, webhookURL, secretToken string,
) error {
	end, err := s.webhookChanges.take(ctx, botToken)
	if err != nil {
		return err
	}
	defer end()

	set := func() error {
		return s.callTelegram(ctx, botToken, "setWebhook", map[string]any{
			"url":                  webhookURL,
			"secret_token":         secretToken,
			"allowed_updates":      []string{"message"},
			"drop_pending_updates": true,
		}, nil)
	}
	err = set()
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusTooManyRequests {
		return err
	}
	select {
	case <-ctx.Done():
		return err
	case <-time.After(webhookPause):
		return set()
	}
}

func (s *Sender) DeleteTelegramWebhook(
	ctx context.Context,
	botToken, webhookUUID string,
) error {
	end, err := s.webhookChanges.take(ctx, botToken)
	if err != nil {
		return err
	}
	defer end()

	var current struct {
		Result struct {
			URL string `json:"url"`
		} `json:"result"`
	}
	err = s.callTelegram(
		ctx, botToken, "getWebhookInfo", map[string]any{}, &current)
	if err != nil || !strings.HasSuffix(current.Result.URL, webhookUUID) {
		return err
	}
	return s.callTelegram(
		ctx, botToken, "deleteWebhook", map[string]any{}, nil)
}

func (s *Sender) callTelegram(
	ctx context.Context,
	botToken, method string,
	body map[string]any,
	answer any,
) error {
	return s.post(
		ctx,
		ChannelTypeTelegram,
		fmt.Sprintf("%s/bot%s/%s", telegramAPIBase, botToken, method),
		body,
		answer,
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
	return s.post(ctx, channelType, webhookURL, body, nil)
}

func (s *Sender) post(
	ctx context.Context,
	service, target string,
	body, answer any,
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
	if answer == nil {
		return nil
	}
	if err := json.NewDecoder(
		io.LimitReader(resp.Body, maxAnswerBytes),
	).Decode(answer); err != nil {
		return fmt.Errorf("read the answer of %s: %w", service, err)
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
