/*
©AngelaMos | 2026
outbox.go

Alerts that wait for delivery, kept apart for each user

While a delivery to a user is running, further alerts wait here. The next batch
takes the oldest one and all others of its rule, so a poll that brings fifty
matches does not send fifty messages. An alert with the same rule and subject
as a waiting one replaces it. At most 256 can wait per user.

Connects to:
  engine.go - puts matches in and delivers the batches
  subject.go - names the item that an alert is about
  queue.go - defines the limit per user
  message.go - writes the text of a batch
*/

package alerts

import (
	"context"
	"slices"
	"sync"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type alert struct {
	rule    Rule
	event   events.Event
	payload map[string]any
	subject string
}

func newAlert(rule Rule, ev events.Event, payload map[string]any) alert {
	return alert{
		rule:    rule,
		event:   ev,
		payload: payload,
		subject: joinFields(payload, subjects[ev.Topic].key),
	}
}

type outbox struct {
	deliver func(ctx context.Context, batch []alert)

	mu      sync.Mutex
	waiting map[string][]alert
	workers sync.WaitGroup
}

func newOutbox(deliver func(ctx context.Context, batch []alert)) *outbox {
	return &outbox{deliver: deliver, waiting: make(map[string][]alert)}
}

func (o *outbox) put(ctx context.Context, a alert) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	userID := a.rule.UserID
	waiting, working := o.waiting[userID]
	if i := slices.IndexFunc(waiting, func(w alert) bool {
		return w.rule.ID == a.rule.ID && w.subject == a.subject
	}); i >= 0 {
		waiting[i] = a
		return true
	}
	if len(waiting) >= maxQueuedPerUser {
		return false
	}
	o.waiting[userID] = append(waiting, a)
	if !working {
		o.workers.Go(func() { o.work(ctx, userID) })
	}
	return true
}

func (o *outbox) work(ctx context.Context, userID string) {
	for batch := o.take(userID); batch != nil; batch = o.take(userID) {
		o.deliver(ctx, batch)
	}
}

func (o *outbox) take(userID string) []alert {
	o.mu.Lock()
	defer o.mu.Unlock()

	waiting := o.waiting[userID]
	if len(waiting) == 0 {
		delete(o.waiting, userID)
		return nil
	}
	var batch, rest []alert
	for _, a := range waiting {
		if a.rule.ID == waiting[0].rule.ID {
			batch = append(batch, a)
		} else {
			rest = append(rest, a)
		}
	}
	o.waiting[userID] = rest
	return batch
}

func (o *outbox) wait() {
	o.workers.Wait()
}
