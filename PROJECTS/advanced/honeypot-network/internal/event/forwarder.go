/*
©AngelaMos | 2026
forwarder.go

Copies processed events to an external stream

Runs on its own subscription to the feed. When the stream is slow or
unreachable only that queue fills up, and storage and the dashboard
carry on.
*/

package event

import (
	"context"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type EventStreamer interface {
	PublishEvent(ctx context.Context, ev *types.Event) error
}

type Forwarder struct {
	events   <-chan *types.Event
	streamer EventStreamer
	logger   zerolog.Logger
}

func NewForwarder(
	feed *Bus, streamer EventStreamer, logger zerolog.Logger,
) *Forwarder {
	return &Forwarder{
		events: feed.Subscribe(
			config.DefaultEventBusBuffer, config.TopicAll,
		),
		streamer: streamer,
		logger:   logger,
	}
}

func (f *Forwarder) Start(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil

		case ev, ok := <-f.events:
			if !ok {
				return nil
			}
			if err := f.streamer.PublishEvent(ctx, ev); err != nil {
				f.logger.Error().
					Err(err).
					Str("event_id", ev.ID).
					Msg("failed to stream event")
			}
		}
	}
}
