/*
©AngelaMos | 2026
persister.go

Writes the last event of every topic to Redis without holding up the event bus

Save only puts an event aside, and Run writes what is waiting. There is one
place for each topic, or for each symbol of a price. So while Redis is slow, a
newer event takes the place of the one before. What Redis refuses stays there
and is written along with the next event. When its context is cancelled, Run
writes once more, for a second at most.

Key exports:
  Persister, NewPersister - Save() for the bus, Run() for a goroutine

Connects to:
  bus.go - calls Save() for every event, through an interface
  store.go - writes to Redis
  redis.go - RedisDeadline() has the second
  main.go - creates it
  stages.go - runs it, and stops it after the bus
*/

package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"sync"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type slot struct {
	topic  events.Topic
	symbol string
}

type Persister struct {
	store  *Store
	logger *slog.Logger

	mu      sync.Mutex
	waiting map[slot]json.RawMessage
	arrived chan struct{}
}

func NewPersister(store *Store, logger *slog.Logger) *Persister {
	if logger == nil {
		logger = slog.Default()
	}
	return &Persister{
		store:   store,
		logger:  logger,
		waiting: map[slot]json.RawMessage{},
		arrived: make(chan struct{}, 1),
	}
}

func (p *Persister) Save(topic events.Topic, payload []byte) {
	at := slot{topic: topic}
	if topic == events.TopicCoinbasePrice {
		at.symbol = symbolOf(payload)
		if at.symbol == "" {
			p.logger.Error("price without a symbol", "topic", topic)
			return
		}
	}
	p.mu.Lock()
	p.waiting[at] = payload
	p.mu.Unlock()

	select {
	case p.arrived <- struct{}{}:
	default:
	}
}

func (p *Persister) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			lastWrite, cancel := core.RedisDeadline(
				context.WithoutCancel(ctx))
			defer cancel()
			p.writeWaiting(lastWrite)
			return ctx.Err()
		case <-p.arrived:
			p.writeWaiting(ctx)
		}
	}
}

func (p *Persister) writeWaiting(ctx context.Context) {
	p.mu.Lock()
	batch := p.waiting
	p.waiting = map[slot]json.RawMessage{}
	p.mu.Unlock()

	for at, payload := range batch {
		if err := p.write(ctx, at, payload); err != nil {
			if !errors.Is(ctx.Err(), context.Canceled) {
				p.logger.Error("persist event failed",
					"err", err, "topic", at.topic)
			}
			break
		}
		delete(batch, at)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	maps.Copy(batch, p.waiting)
	p.waiting = batch
}

func (p *Persister) write(
	ctx context.Context,
	at slot,
	payload json.RawMessage,
) error {
	if at.symbol != "" {
		return p.store.MergeSymbolMap(ctx, at.topic, at.symbol, payload)
	}
	return p.store.PutLatest(ctx, at.topic, payload)
}

func symbolOf(payload []byte) string {
	var tick struct {
		Symbol string `json:"symbol"`
	}
	if err := json.Unmarshal(payload, &tick); err != nil {
		return ""
	}
	return tick.Symbol
}
