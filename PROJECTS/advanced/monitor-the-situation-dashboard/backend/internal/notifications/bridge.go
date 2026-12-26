// ©AngelaMos | 2026
// bridge.go

package notifications

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/cenkalti/backoff/v4"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

// Bridge wires the notifications module into the alerts engine. The engine
// only knows which channels a user has. The webhook URL or bot token behind a
// channel is decrypted here, for the moment it takes to send a message.
type Bridge struct {
	service *Service
	logger  *slog.Logger
}

func NewBridge(service *Service, logger *slog.Logger) *Bridge {
	if logger == nil {
		logger = slog.Default()
	}
	return &Bridge{service: service, logger: logger}
}

// LoadChannels implements alerts.ChannelLoader. A channel that is marked as
// invalid must not get any alerts.
func (b *Bridge) LoadChannels(
	ctx context.Context,
	userID string,
) ([]alerts.Channel, error) {
	stored, err := b.service.repo.ListChannels(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("load webhook channels: %w", err)
	}
	channels := make([]alerts.Channel, 0, len(stored)+1)
	for _, ch := range stored {
		if !ch.Invalid {
			channels = append(channels, alerts.Channel{
				ID: ch.ID, UserID: userID, Type: ch.Type,
			})
		}
	}

	tw, err := b.service.repo.GetTelegramWebhook(ctx, userID)
	switch {
	case errors.Is(err, core.ErrNotFound):
	case err != nil:
		b.logger.Warn("alerts: load telegram channel failed",
			"user_id", userID, "err", err)
	case tw.IsLinked() && !tw.Invalid:
		channels = append(channels, alerts.Channel{
			ID:     ChannelTypeTelegram + ":" + userID,
			UserID: userID,
			Type:   ChannelTypeTelegram,
		})
	}
	return channels, nil
}

// SendAlert implements alerts.Notifier.
func (b *Bridge) SendAlert(
	ctx context.Context,
	ch alerts.Channel,
	message string,
) error {
	var err error
	if ch.Type == ChannelTypeTelegram {
		err = b.service.sendToTelegram(ctx, ch.UserID, message)
	} else {
		err = b.service.sendToChannel(ctx, ch.ID, ch.UserID, message)
	}
	if err == nil || isTemporary(err) {
		return err
	}
	return backoff.Permanent(err)
}
