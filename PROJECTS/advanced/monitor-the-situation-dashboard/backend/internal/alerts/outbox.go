// ©AngelaMos | 2026
// outbox.go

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

// Alerts that arrive during a delivery wait and go out together. Without that,
// a poll that brings fifty victims would send fifty messages.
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
