/*
©AngelaMos | 2026
bus.go

In-process event bus with fan-out pub/sub for honeypot events

All honeypot services publish events to named topics. Subscribers
receive events on buffered channels. Publish is non-blocking: if a
subscriber channel is full the event is dropped to prevent a slow
consumer from back-pressuring producers. Supports wildcard
subscription via the "all" topic which receives every published event.

A channel is full when it holds its number of events or a fixed amount
of captured data, whichever comes first, because attackers decide how
large an event gets. Dropped events are counted, and ReportDrops logs
how many there were.
*/

package event

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type subscriber struct {
	ch     chan *types.Event
	topics map[string]bool

	mu     sync.Mutex
	sizes  []int
	queued int
}

func (s *subscriber) offer(ev *types.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	for len(s.sizes) > len(s.ch) {
		s.queued -= s.sizes[0]
		s.sizes = s.sizes[1:]
	}

	size := capturedBytes(ev)
	if s.queued+size > config.DefaultMaxQueuedBytes {
		return false
	}

	select {
	case s.ch <- ev:
		s.sizes = append(s.sizes, size)
		s.queued += size
		return true
	default:
		return false
	}
}

func capturedBytes(ev *types.Event) int {
	size := len(ev.ServiceData)
	if ev.File != nil {
		size += len(ev.File.Content)
	}
	return size
}

type Bus struct {
	mu          sync.RWMutex
	subscribers []*subscriber
	closed      bool
	dropped     atomic.Uint64
}

func NewBus() *Bus {
	return &Bus{}
}

func (b *Bus) Subscribe(
	bufSize int, topics ...string,
) <-chan *types.Event {
	b.mu.Lock()
	defer b.mu.Unlock()

	topicSet := make(map[string]bool, len(topics))
	for _, t := range topics {
		topicSet[t] = true
	}

	sub := &subscriber{
		ch:     make(chan *types.Event, bufSize),
		topics: topicSet,
	}

	b.subscribers = append(b.subscribers, sub)
	return sub.ch
}

func (b *Bus) Publish(topic string, ev *types.Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return
	}

	for _, sub := range b.subscribers {
		if !sub.topics[topic] && !sub.topics[config.TopicAll] {
			continue
		}
		if !sub.offer(ev) {
			b.dropped.Add(1)
		}
	}
}

func (b *Bus) Dropped() uint64 {
	return b.dropped.Load()
}

func (b *Bus) ReportDrops(
	ctx context.Context, logger zerolog.Logger,
) {
	ticker := time.NewTicker(config.DefaultDropReportInterval)
	defer ticker.Stop()

	var reported uint64
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}

		if dropped := b.Dropped(); dropped > reported {
			logger.Warn().
				Uint64("events", dropped-reported).
				Msg("events lost, storage cannot keep up")
			reported = dropped
		}
	}
}

func (b *Bus) Unsubscribe(ch <-chan *types.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, sub := range b.subscribers {
		if sub.ch == ch {
			close(sub.ch)
			b.subscribers = append(
				b.subscribers[:i],
				b.subscribers[i+1:]...,
			)
			return
		}
	}
}

func (b *Bus) Shutdown() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	for _, sub := range b.subscribers {
		close(sub.ch)
	}
	b.subscribers = nil
}

func (b *Bus) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subscribers)
}
