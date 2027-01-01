/*
©AngelaMos | 2026
publisher_test.go

Tests for new events, and for the budget that slows down a flood

The budget is the one that serve gives the sensor, 200 events at once and
then 50 a second. Waiting for it takes no time, because the clock belongs to
synctest.

Tests:
  An event takes its address, ports and service from the session
  Every kind of event has a topic
  A flood has to wait, another address does not, and no event is lost
  A disconnect never waits, and a large event uses up more of the budget
  The event of a client that has hung up is still published

Connects to:
  publisher.go - the code under test
  limiter.go - NewIPLimiter() makes the budget
  processor_test.go - uses capturedSession() as well
*/

package event

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func capturedSession(ip string) *types.Session {
	return &types.Session{
		ID:          "sess-001",
		SensorID:    "hive-01",
		ServiceType: types.ServiceFTP,
		SourceIP:    ip,
		SourcePort:  54321,
		DestPort:    2121,
	}
}

func budgetedPublisher(
	t *testing.T,
) (*Publisher, <-chan *types.Event) {
	t.Helper()

	budget := ratelimit.NewIPLimiter(
		config.DefaultEventRate, config.DefaultEventBurst,
	)
	bus := NewBus()
	t.Cleanup(func() {
		budget.Stop()
		bus.Shutdown()
	})
	queue := bus.Subscribe(
		config.DefaultEventBusBuffer, config.TopicAll,
	)
	return NewPublisher(bus, budget), queue
}

func TestEventsDescribeTheirSession(t *testing.T) {
	sess := capturedSession("203.0.113.7")
	ev := New(
		sess, types.EventCommand,
		map[string]string{"command": "NOOP"}, "first", "second",
	)

	assert.NotEmpty(t, ev.ID)
	assert.WithinDuration(t, time.Now(), ev.Timestamp, time.Second)
	assert.JSONEq(t, `{"command": "NOOP"}`, string(ev.ServiceData))
	assert.Equal(t, &types.Event{
		ID:            ev.ID,
		Timestamp:     ev.Timestamp,
		ServiceData:   ev.ServiceData,
		SessionID:     "sess-001",
		SensorID:      "hive-01",
		ServiceType:   types.ServiceFTP,
		EventType:     types.EventCommand,
		SourceIP:      "203.0.113.7",
		SourcePort:    54321,
		DestPort:      2121,
		Protocol:      types.ProtocolTCP,
		SchemaVersion: config.SchemaVersion,
		Tags:          []string{"first", "second"},
	}, ev)

	assert.Nil(t, New(sess, types.EventConnect, nil).ServiceData)
}

func TestEveryKindOfEventHasATopic(t *testing.T) {
	topics := map[types.EventType]string{
		types.EventConnect:       config.TopicConnect,
		types.EventDisconnect:    config.TopicDisconnect,
		types.EventLoginSuccess:  config.TopicAuth,
		types.EventLoginFailed:   config.TopicAuth,
		types.EventCommand:       config.TopicCommand,
		types.EventCommandOutput: config.TopicCommand,
		types.EventRequest:       config.TopicCommand,
		types.EventExploit:       config.TopicExploit,
		types.EventScan:          config.TopicScan,
		types.EventFileUpload:    config.TopicFile,
		types.EventFileDownload:  config.TopicFile,
	}

	for kind, topic := range topics {
		t.Run(kind.String(), func(t *testing.T) {
			publisher, _ := budgetedPublisher(t)
			queue := publisher.bus.Subscribe(1, topic)
			require.NoError(t, publisher.Publish(
				t.Context(),
				New(capturedSession("203.0.113.7"), kind, nil),
			))
			require.Len(t, queue, 1)
			assert.Equal(t, kind, (<-queue).EventType)
		})
	}
}

func TestFloodingAddressIsSlowedDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		publisher, queue := budgetedPublisher(t)
		publish := func(ip string, count int) time.Duration {
			start := time.Now()
			for range count {
				require.NoError(t, publisher.Publish(
					t.Context(), New(
						capturedSession(ip), types.EventCommand, nil,
					),
				))
			}
			return time.Since(start)
		}

		const seconds = 10
		flood := config.DefaultEventBurst +
			seconds*config.DefaultEventRate
		took := publish("203.0.113.7", flood)
		assert.InDelta(t, seconds, took.Seconds(), 0.1)
		assert.Zero(t, publish("198.51.100.9", 1))
		assert.Len(t, queue, flood+1, "slowed down, not dropped")
	})
}

func TestDisconnectDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		publisher, queue := budgetedPublisher(t)
		sess := capturedSession("203.0.113.7")
		start := time.Now()
		for range 2 * config.DefaultEventBurst {
			require.NoError(t, publisher.Publish(
				t.Context(), New(sess, types.EventDisconnect, nil),
			))
		}
		assert.Zero(t, time.Since(start))
		assert.Len(t, queue, 2*config.DefaultEventBurst)
	})
}

func TestLargeEventsUseUpMoreOfTheBudget(t *testing.T) {
	const megabyte = 1 << 20
	command := func() *types.Event {
		ev := New(
			capturedSession("203.0.113.7"), types.EventCommand, nil,
		)
		ev.ServiceData = make([]byte, megabyte)
		return ev
	}
	upload := func() *types.Event {
		ev := New(
			capturedSession("203.0.113.7"), types.EventFileUpload, nil,
		)
		ev.File = &types.CapturedFile{Content: make([]byte, megabyte)}
		return ev
	}

	for name, create := range map[string]func() *types.Event{
		"command": command, "upload": upload,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				publisher, _ := budgetedPublisher(t)
				start := time.Now()
				for range 5 {
					require.NoError(t, publisher.Publish(
						t.Context(), create(),
					))
				}
				assert.Greater(t, time.Since(start), 10*time.Second)
			})
		})
	}
}

func TestEventIsPublishedWhenItsClientIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		publisher, queue := budgetedPublisher(t)
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		publish := func() error {
			return publisher.Publish(gone, New(
				capturedSession("203.0.113.7"), types.EventCommand, nil,
			))
		}

		for range config.DefaultEventBurst {
			require.NoError(t, publish())
		}
		require.ErrorIs(t, publish(), context.Canceled)
		assert.Len(t, queue, config.DefaultEventBurst+1)
	})
}
