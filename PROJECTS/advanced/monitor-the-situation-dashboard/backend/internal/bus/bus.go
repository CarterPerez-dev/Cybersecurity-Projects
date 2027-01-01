/*
©AngelaMos | 2026
bus.go

Event bus between the collectors and whatever uses their events

Emit puts an event into a buffer, for 512 events by default, and never waits. If
the buffer is full, the event is dropped. Run takes out one event after the
other and hands it to the snapshot, to the browsers and then to each subscriber.
A subscriber that falls behind misses events without holding up the others, and
the log says once a minute how many. When its context is cancelled, Run hands
over what is still in the buffer and closes the channels of the subscribers.

Key exports:
  Bus, New, Config - Emit() for the collectors, Subscribe(), and Run()

Connects to:
  persister.go - has the interfaces to the snapshot and to the browsers
  collectors - call Emit() through interfaces of their own
  dispatcher.go - reads the channel from Subscribe() for the alert engine
  main.go - creates the bus
  stages.go - runs it, and stops it after the collectors
*/

package bus

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	defaultBufferSize     = 512
	defaultSubscriberSize = 256
	dropReportInterval    = time.Minute
)

type Config struct {
	BufferSize  int
	Persister   Persister
	Broadcaster Broadcaster
	Logger      *slog.Logger
}

type Bus struct {
	ch          chan events.Event
	persister   Persister
	broadcaster Broadcaster
	logger      *slog.Logger
	dropped     atomic.Uint64

	subsMu      sync.RWMutex
	subscribers []chan events.Event
	subDropped  atomic.Uint64
}

func New(cfg Config) *Bus {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultBufferSize
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Bus{
		ch:          make(chan events.Event, cfg.BufferSize),
		persister:   cfg.Persister,
		broadcaster: cfg.Broadcaster,
		logger:      logger,
	}
}

func (b *Bus) Emit(ev events.Event) {
	select {
	case b.ch <- ev:
	default:
		b.dropped.Add(1)
		b.logger.Warn("event bus full, dropped",
			"topic", ev.Topic, "source", ev.Source)
	}
}

func (b *Bus) DroppedCount() uint64 {
	return b.dropped.Load()
}

func (b *Bus) SubscriberDroppedCount() uint64 {
	return b.subDropped.Load()
}

func (b *Bus) Subscribe() <-chan events.Event {
	b.subsMu.Lock()
	defer b.subsMu.Unlock()
	ch := make(chan events.Event, defaultSubscriberSize)
	b.subscribers = append(b.subscribers, ch)
	return ch
}

func (b *Bus) Run(ctx context.Context) error {
	defer b.closeSubscribers()
	report := time.NewTicker(dropReportInterval)
	defer report.Stop()
	reported := uint64(0)
	for {
		select {
		case <-ctx.Done():
			b.deliverWaiting()
			b.reportDrops(reported)
			return ctx.Err()
		case ev := <-b.ch:
			b.deliver(ev)
		case <-report.C:
			reported = b.reportDrops(reported)
		}
	}
}

func (b *Bus) deliverWaiting() {
	for {
		select {
		case ev := <-b.ch:
			b.deliver(ev)
		default:
			return
		}
	}
}

func (b *Bus) deliver(ev events.Event) {
	payload, err := json.Marshal(ev.Payload)
	if err != nil {
		b.logger.Error("marshal payload failed",
			"err", err, "topic", ev.Topic)
		return
	}
	if b.persister != nil {
		b.persister.Save(ev.Topic, payload)
	}
	if b.broadcaster != nil {
		b.broadcaster.Broadcast(string(ev.Topic), payload)
	}
	b.fanout(ev)
}

func (b *Bus) reportDrops(reported uint64) (total uint64) {
	total = b.subDropped.Load()
	if total > reported {
		b.logger.Warn("a subscriber of the event bus was too slow, "+
			"it has missed events", "count", total-reported)
	}
	return total
}

func (b *Bus) fanout(ev events.Event) {
	b.subsMu.RLock()
	subs := b.subscribers
	b.subsMu.RUnlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			b.subDropped.Add(1)
		}
	}
}

func (b *Bus) closeSubscribers() {
	b.subsMu.Lock()
	defer b.subsMu.Unlock()
	for _, ch := range b.subscribers {
		close(ch)
	}
	b.subscribers = nil
}
