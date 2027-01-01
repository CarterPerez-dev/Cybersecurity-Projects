/*
©AngelaMos | 2026
turns.go

Lets requests that change the same Telegram bot do it one after the other

A change goes to the database first and then to Telegram, which can take ten
seconds. If two of them were under way at once, the later one could reach
Telegram first, and the earlier one would undo it there. So the requests queue
in the order in which they came, and each waits until it is its turn, but not
longer than its own time. A queue that nobody needs any more is forgotten, and
the token of the bot with it.

Connects to:
  service.go - has a queue for each user, who can replace a bot with another
  sender.go - has a queue for each bot, because two users can have the same one
*/

package notifications

import (
	"context"
	"fmt"
	"sync"

	"golang.org/x/sync/semaphore"
)

type turns struct {
	mu     sync.Mutex
	queues map[string]*queue
}

type queue struct {
	turn     *semaphore.Weighted
	requests int
}

func newTurns() *turns {
	return &turns{queues: make(map[string]*queue)}
}

func (t *turns) take(
	ctx context.Context,
	key string,
) (end func(), err error) {
	turn := t.enter(key)
	if err := turn.Acquire(ctx, 1); err != nil {
		t.leave(key)
		return nil, fmt.Errorf(
			"wait for an earlier change to the bot: %w", err)
	}
	return func() {
		turn.Release(1)
		t.leave(key)
	}, nil
}

func (t *turns) enter(key string) (turn *semaphore.Weighted) {
	t.mu.Lock()
	defer t.mu.Unlock()
	q := t.queues[key]
	if q == nil {
		q = &queue{turn: semaphore.NewWeighted(1)}
		t.queues[key] = q
	}
	q.requests++
	return q.turn
}

func (t *turns) leave(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	q := t.queues[key]
	q.requests--
	if q.requests == 0 {
		delete(t.queues, key)
	}
}
