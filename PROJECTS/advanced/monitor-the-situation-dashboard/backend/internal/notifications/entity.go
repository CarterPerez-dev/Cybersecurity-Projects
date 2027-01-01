/*
©AngelaMos | 2026
entity.go

Database rows of the notification channels

A Channel is a Slack or Discord webhook, a TelegramWebhook is the bot of a
user. The webhook URL and the bot token are only stored encrypted, each with
its nonce.

Key exports:
  Channel, TelegramWebhook - Rows of alert_channels and telegram_webhooks
  ChannelTypeSlack, ChannelTypeDiscord, ChannelTypeTelegram - Service names

Connects to:
  repository.go - reads and writes the rows
  service.go - creates them and sends through them
  bridge.go - turns them into channels of the alert engine
*/

package notifications

import "time"

const (
	ChannelTypeSlack    = "slack"
	ChannelTypeDiscord  = "discord"
	ChannelTypeTelegram = "telegram"
)

type Channel struct {
	ID        string    `db:"id"`
	UserID    string    `db:"user_id"`
	Type      string    `db:"type"`
	Label     string    `db:"label"`
	ConfigEnc []byte    `db:"config_enc"`
	Nonce     []byte    `db:"nonce"`
	Invalid   bool      `db:"invalid"`
	CreatedAt time.Time `db:"created_at"`
	UpdatedAt time.Time `db:"updated_at"`
}

type TelegramWebhook struct {
	UserID        string    `db:"user_id"`
	WebhookUUID   string    `db:"webhook_uuid"`
	SecretToken   string    `db:"secret_token"`
	BotTokenEnc   []byte    `db:"bot_token_enc"`
	BotTokenNonce []byte    `db:"bot_token_nonce"`
	ChatID        *int64    `db:"chat_id"`
	PendingLink   bool      `db:"pending_link"`
	LinkCode      *string   `db:"link_code"`
	Invalid       bool      `db:"invalid"`
	CreatedAt     time.Time `db:"created_at"`
}

func (t *TelegramWebhook) IsLinked() bool {
	return !t.PendingLink && t.ChatID != nil
}
