/*
©AngelaMos | 2026
bus_test.go

Tests for the event bus, with fakes that record what it saves and sends

Tests:
  An event reaches both fakes, and Run ends when its context is cancelled
  Events that are still waiting then reach everybody before Run ends
  Emit drops events instead of waiting when the buffer is full
  Events that a subscriber misses are logged once a minute, and at the end

Connects to:
  bus.go - the code under test
  persister.go - Broadcast keeps what one of the fakes has sent
*/

package bus_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type capturePersister struct {
	mu    sync.Mutex
	saved [][]byte
}

func (c *capturePersister) Save(_ events.Topic, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.saved = append(c.saved, payload)
}

func (c *capturePersister) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.saved)
}

type captureBroadcaster struct {
	mu   sync.Mutex
	sent []bus.Broadcast
}

func (b *captureBroadcaster) Broadcast(topic string, payload []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, bus.Broadcast{Topic: topic, Payload: payload})
}

func (b *captureBroadcaster) Count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sent)
}

func TestBus_EmitFlowsThroughDispatcher(t *testing.T) {
	persist := &capturePersister{}
	cast := &captureBroadcaster{}

	b := bus.New(bus.Config{
		BufferSize:  16,
		Persister:   persist,
		Broadcaster: cast,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()

	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	b.Emit(events.Event{
		Topic:     events.TopicHeartbeat,
		Timestamp: now,
		Source:    "heartbeat",
		Payload:   map[string]string{"ts": now.Format(time.RFC3339Nano)},
	})

	require.Eventually(t, func() bool {
		return persist.Count() == 1 && cast.Count() == 1
	}, 2*time.Second, 10*time.Millisecond)

	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestBus_DeliversWhatIsWaitingBeforeItEnds(t *testing.T) {
	const waiting = 100
	persist, cast := &capturePersister{}, &captureBroadcaster{}
	b := bus.New(bus.Config{Persister: persist, Broadcaster: cast})
	subscriber := b.Subscribe()
	for range waiting {
		b.Emit(events.Event{Topic: events.TopicHeartbeat})
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()

	require.ErrorIs(t, b.Run(stopped), context.Canceled)
	require.Equal(t, waiting, persist.Count())
	require.Equal(t, waiting, cast.Count())
	received := 0
	for range subscriber {
		received++
	}
	require.Equal(t, waiting, received)
}

func TestBus_DropOnFullBuffer(t *testing.T) {
	persist := &capturePersister{}
	cast := &captureBroadcaster{}

	b := bus.New(bus.Config{
		BufferSize:  1,
		Persister:   persist,
		Broadcaster: cast,
	})

	for i := 0; i < 50; i++ {
		b.Emit(events.Event{Topic: events.TopicHeartbeat, Source: "stress"})
	}
	require.Positive(t, b.DroppedCount())
}

func TestBus_LogsWhatASubscriberMissesOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logged bytes.Buffer
		b := bus.New(bus.Config{
			Logger: slog.New(slog.NewTextHandler(&logged, nil)),
		})
		buffer := cap(b.Subscribe())
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- b.Run(ctx) }()

		linesAfter := func(emitted int, wait time.Duration) []string {
			logged.Reset()
			for range emitted {
				b.Emit(events.Event{Topic: events.TopicHeartbeat})
			}
			time.Sleep(wait)
			synctest.Wait()
			return strings.Split(strings.TrimSpace(logged.String()), "\n")
		}
		const betweenTwoLines = 20 * time.Second
		const severalLines = 10*time.Minute + 5*time.Second
		require.Equal(t, []string{""}, linesAfter(buffer, severalLines))
		require.Equal(t, []string{""}, linesAfter(3, betweenTwoLines))
		lines := linesAfter(4, severalLines)
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], "missed events")
		require.Contains(t, lines[0], "count=7")
		require.Equal(t, []string{""}, linesAfter(5, betweenTwoLines))

		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Contains(t, logged.String(), "count=5")
		require.EqualValues(t, 12, b.SubscriberDroppedCount())
	})
}
