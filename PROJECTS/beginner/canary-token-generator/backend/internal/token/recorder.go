/*
©AngelaMos | 2026
recorder.go

Hands hits over to the event service, which knows no tokens

The event package cannot import this one, so it gets NotifyInfo() in place of
the token.

Key exports:
  Recorder - The EventRecorder of the handlers

Connects to:
  handler.go, handler.go (mysql) - report their hits to it
  service.go (event) - Record() and RecordLater() take them
  main.go (canary) - creates it for both handlers
*/

package token

import (
	"context"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

type Recorder struct {
	Events *event.Service
}

func (r Recorder) Record(
	ctx context.Context,
	t *Token,
	evt *event.Event,
) error {
	return r.Events.Record(ctx, t.NotifyInfo(), evt)
}

func (r Recorder) RecordLater(
	tokenID, sourceIP string,
	at time.Time,
	find FindHit,
) {
	r.Events.RecordLater(tokenID, sourceIP, at, func(
		ctx context.Context,
	) (event.NotifyInfo, *event.Event, error) {
		t, evt, err := find(ctx)
		if err != nil || evt == nil {
			return event.NotifyInfo{}, nil, err
		}
		return t.NotifyInfo(), evt, nil
	})
}
