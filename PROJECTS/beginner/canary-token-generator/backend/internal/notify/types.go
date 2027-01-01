/*
©AngelaMos | 2026
types.go

The two interfaces that the notification service calls

When an alert fails, a sender returns the answer of the receiver in the error
and never logs it. That text can repeat a bot token or a webhook URL, and
dispatch (service.go) hides the longer parts of the token, the path and the
query before it logs the error. The rule for that is in secrets.go.

Key exports:
  Sender - One alert channel
  StatusWriter - Stores how an alert went

Connects to:
  sender.go (telegram), sender.go (webhook) - implement Sender
  repository.go (event) - implements StatusWriter
  service.go - calls both
*/

package notify

import (
	"context"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

type Sender interface {
	Channel() string
	Send(
		ctx context.Context,
		info event.NotifyInfo,
		evt *event.Event,
	) error
}

type StatusWriter interface {
	UpdateNotifyStatus(
		ctx context.Context,
		eventID int64,
		status event.NotifyStatus,
		sentAt *time.Time,
	) error
}
