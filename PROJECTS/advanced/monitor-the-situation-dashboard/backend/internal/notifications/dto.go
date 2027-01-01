/*
©AngelaMos | 2026
dto.go

Bodies of the requests and responses of the notification API

No response contains the bot token or the webhook URL of a Slack or Discord
channel. The webhook_url in the responses about Telegram is an address of this
backend, which Telegram calls. Only the answer to a registration says whether
Telegram has accepted it, because the backend does not store that. The answer
to a call of Telegram can be a telegramReply, a message that it then sends.

Key exports:
  CreateChannelRequest, RegisterTelegramRequest - A new webhook, or a new bot
  ChannelListResponse - All channels of a user and the state of the bot
  RegisterTelegramResponse - Webhook of the bot and the code that links a chat

Connects to:
  handler.go - decodes the requests and checks their validate tags
  service.go - fills the responses, stores webhookChannelConfig encrypted
*/

package notifications

import "time"

type ChannelResponse struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Label     string    `json:"label"`
	Invalid   bool      `json:"invalid"`
	CreatedAt time.Time `json:"created_at"`
}

type TelegramStatusResponse struct {
	Configured  bool      `json:"configured"`
	Linked      bool      `json:"linked"`
	PendingLink bool      `json:"pending_link"`
	Invalid     bool      `json:"invalid"`
	LinkCode    *string   `json:"link_code,omitempty"`
	WebhookURL  string    `json:"webhook_url,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
}

type RegisterTelegramResponse struct {
	WebhookURL        string `json:"webhook_url"`
	WebhookRegistered bool   `json:"webhook_registered"`
	LinkCode          string `json:"link_code"`
}

type ChannelListResponse struct {
	Channels []ChannelResponse      `json:"channels"`
	Telegram TelegramStatusResponse `json:"telegram"`
}

type CreateChannelRequest struct {
	Type       string `json:"type"        validate:"required,oneof=slack discord"`
	Label      string `json:"label"       validate:"required,min=1,max=100"`
	WebhookURL string `json:"webhook_url" validate:"required,url,max=2048"`
}

type RegisterTelegramRequest struct {
	BotToken string `json:"bot_token" validate:"required,min=10,max=200"`
}

type webhookChannelConfig struct {
	WebhookURL string `json:"webhook_url"`
}

type telegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

type telegramReply struct {
	Method string `json:"method"`
	ChatID int64  `json:"chat_id"`
	Text   string `json:"text"`
}
