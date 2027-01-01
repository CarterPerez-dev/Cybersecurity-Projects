/*
©AngelaMos | 2026
storage_test.go

Tests for what happens to a record that the store does not take

troubledStore refuses the records that a test chooses, as if PostgreSQL were
away or found a mistake. The clock is the one of synctest where a test waits.

Tests:
  While the store is away nothing is lost, and the dashboard goes on
  A record that is refused for a mistake holds up no other
  At the end the log names or counts the events that were not stored

Connects to:
  storage.go - the code under test
  processor_test.go - has memoryStore
  bus_test.go - has testEvent()
*/

package event

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

var errAway = &net.OpError{Op: "dial", Err: errors.New("refused")}

type troubledStore struct {
	memoryStore
	trouble func(ev *types.Event) error
}

func (s *troubledStore) SaveRecord(
	ctx context.Context, record *types.Record,
) error {
	if err := s.trouble(record.Event); err != nil {
		return err
	}
	return s.memoryStore.SaveRecord(ctx, record)
}

func publishAll(bus *Bus, events int) {
	for range events {
		bus.Publish(config.TopicAll, testEvent(config.TopicAll))
	}
}

func TestAStoreThatIsAwayLosesNothingAndHoldsUpNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const events = 3
		var log bytes.Buffer
		var isBack atomic.Bool
		stored := &troubledStore{trouble: func(*types.Event) error {
			if isBack.Load() {
				return nil
			}
			return errAway
		}}
		bus, feed, records := NewBus(), NewBus(), NewBus()
		live := feed.Subscribe(events, config.TopicAll)
		go func() {
			_ = NewProcessor(
				1, bus, feed, records, nil, nil, zerolog.Nop(),
			).Start(t.Context())
		}()
		storage := NewStorage(1, records, stored, nil, zerolog.New(&log))
		stopped := make(chan error, 1)
		go func() { stopped <- storage.Start(t.Context()) }()
		synctest.Wait()

		publishAll(bus, events)
		time.Sleep(time.Minute)
		synctest.Wait()
		assert.Len(t, live, events, "the dashboard goes on")
		assert.Zero(t, stored.storedEvents())
		assert.Equal(t, 1, strings.Count(log.String(), "\n"))
		assert.Contains(t, log.String(), "the database is away")

		isBack.Store(true)
		bus.Shutdown()
		synctest.Wait()
		records.Shutdown()
		require.NoError(t, <-stopped)
		assert.Equal(t, events, stored.storedEvents())
	})
}

func TestARecordThatIsRefusedHoldsUpNoOther(t *testing.T) {
	var log bytes.Buffer
	refused, accepted := testEvent(config.TopicAll), testEvent(config.TopicAll)
	refused.ID, accepted.ID = "refused", "accepted"
	stored := &troubledStore{trouble: func(ev *types.Event) error {
		if ev == refused {
			return errors.New("no such type")
		}
		return nil
	}}
	records := NewBus()
	storage := NewStorage(1, records, stored, nil, zerolog.New(&log))

	records.Publish(config.TopicAll, refused)
	records.Publish(config.TopicAll, accepted)
	records.Shutdown()
	require.NoError(t, storage.Start(t.Context()))

	assert.Equal(t, []*types.Event{accepted}, stored.events)
	assert.Contains(t, log.String(), `"event_id":"refused"`)
}

func TestTheEndNamesTheEventsThatWereNotStored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const events = 5
		var log bytes.Buffer
		records := NewBus()
		storage := NewStorage(1, records, &troubledStore{
			trouble: func(*types.Event) error { return errAway },
		}, nil, zerolog.New(&log))
		publishAll(records, events)
		ctx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()

		require.ErrorIs(t, storage.Start(ctx), context.DeadlineExceeded)

		named := strings.Count(log.String(), "failed to persist")
		assert.Contains(t, log.String(), fmt.Sprintf(
			`"events":%d,"message":"events lost`, events-named,
		))
	})
}
