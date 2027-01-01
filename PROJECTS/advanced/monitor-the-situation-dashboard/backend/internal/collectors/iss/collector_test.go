/*
©AngelaMos | 2026
collector_test.go

Tests for the collector of the position and the orbit

Most of them use fakes in a synctest bubble, which has a clock of its own, so
days of polls take no time. The one for restarts uses the real client and the
real store, with local servers and a Redis in a container.

Tests:
  The position is sent every ten seconds
  A position that cannot be fetched, or that stands still, fails the poll
  The orbit is downloaded once a day, and not at all without Redis
  After a restart the orbit is not asked for again, whatever the answer was

Connects to:
  collector.go, tle_store.go - the code under test
  client_test.go - has orbitServer() and the recorded answers
  testdb.go - starts Redis
*/

package iss_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fakeFetcher struct {
	posErr       error
	standsStill  bool
	lastPosition time.Time
	tleN         int
}

func (f *fakeFetcher) FetchPosition(context.Context) (iss.Position, error) {
	if f.posErr != nil {
		return iss.Position{}, f.posErr
	}
	if f.lastPosition.IsZero() || !f.standsStill {
		f.lastPosition = time.Now()
	}
	return iss.Position{
		Timestamp: f.lastPosition.Unix(), FetchedAt: time.Now().UTC(),
	}, nil
}

func (f *fakeFetcher) FetchTLE(context.Context) (iss.TLE, error) {
	f.tleN++
	return iss.TLE{Line1: "1 25544U test", Line2: "2 25544 test"}, nil
}

type fakeStore struct {
	reservedUntil time.Time
	reserveErr    error
	saved         []iss.TLE
}

func (s *fakeStore) Reserve(
	_ context.Context,
	interval time.Duration,
) (time.Duration, error) {
	if s.reserveErr != nil {
		return 0, s.reserveErr
	}
	if wait := time.Until(s.reservedUntil); wait > 0 {
		return wait, nil
	}
	s.reservedUntil = time.Now().Add(interval)
	return 0, nil
}

func (s *fakeStore) Save(_ context.Context, tle iss.TLE) error {
	s.saved = append(s.saved, tle)
	return nil
}

type fakeEmitter struct {
	events []events.Event
}

func (e *fakeEmitter) Emit(ev events.Event) {
	e.events = append(e.events, ev)
}

type recordingState struct {
	successes int
	failures  []string
}

func (s *recordingState) RecordSuccess(context.Context, string, int64) {
	s.successes++
}

func (s *recordingState) RecordError(_ context.Context, _, msg string) {
	s.failures = append(s.failures, msg)
}

func run(t *testing.T, cfg iss.CollectorConfig, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	require.ErrorIs(t,
		iss.NewCollector(cfg).Run(ctx), context.DeadlineExceeded)
}

func TestCollector_EmitsThePositionEveryTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emitter, state := &fakeEmitter{}, &recordingState{}
		run(t, iss.CollectorConfig{
			Fetcher:  &fakeFetcher{},
			TLEStore: &fakeStore{},
			Emitter:  emitter,
			State:    state,
		}, time.Minute-time.Second)

		require.Len(t, emitter.events, 6)
		for _, ev := range emitter.events {
			require.Equal(t, events.TopicISSPosition, ev.Topic)
		}
		require.Equal(t, recordingState{successes: 6}, *state)
	})
}

func TestCollector_AFailedPositionRecordsState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emitter, state := &fakeEmitter{}, &recordingState{}
		run(t, iss.CollectorConfig{
			Fetcher:  &fakeFetcher{posErr: errors.New("upstream 503")},
			TLEStore: &fakeStore{},
			Emitter:  emitter,
			State:    state,
		}, time.Second)

		require.Empty(t, emitter.events)
		require.Equal(t,
			recordingState{failures: []string{"upstream 503"}}, *state)
	})
}

func TestCollector_APositionThatStandsStillIsNotShownAsTheCurrentOne(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		emitter, state := &fakeEmitter{}, &recordingState{}
		run(t, iss.CollectorConfig{
			Fetcher:  &fakeFetcher{standsStill: true},
			TLEStore: &fakeStore{},
			Emitter:  emitter,
			State:    state,
		}, 10*time.Minute-time.Second)

		const polls, inFiveMinutes = 60, 31
		require.Len(t, emitter.events, inFiveMinutes)
		require.Equal(t, inFiveMinutes, state.successes)
		require.Len(t, state.failures, polls-inFiveMinutes)
		require.Contains(t, state.failures[0], "iss position: none since")
	})
}

func TestCollector_DownloadsTheOrbitOnceADay(t *testing.T) {
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		reservedFor time.Duration
		reserveErr  error
		runs        time.Duration
		downloads   int
	}{
		"first start":       {runs: 2*day + time.Minute, downloads: 3},
		"restart":           {reservedFor: 6 * time.Hour, runs: 5 * time.Hour},
		"due after a while": {6 * time.Hour, nil, 7 * time.Hour, 1},
		"redis is down":     {0, errors.New("no answer"), 2 * day, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fetcher := &fakeFetcher{}
				store := &fakeStore{
					reservedUntil: time.Now().Add(tc.reservedFor),
					reserveErr:    tc.reserveErr,
				}
				run(t, iss.CollectorConfig{
					PositionInterval: time.Hour,
					Fetcher:          fetcher,
					TLEStore:         store,
					Emitter:          &fakeEmitter{},
					State:            &recordingState{},
				}, tc.runs)
				require.Equal(t, tc.downloads, fetcher.tleN)
				require.Len(t, store.saved, tc.downloads)
			})
		})
	}
}

type positions chan events.Event

func (p positions) Emit(ev events.Event) {
	select {
	case p <- ev:
	default:
	}
}

func startAndStop(t *testing.T, rdb *redis.Client, celestrak string) {
	t.Helper()
	recorded := recordedPosition(t)
	whereTheISSAt := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			now := strconv.FormatInt(time.Now().Unix(), 10)
			_, _ = w.Write([]byte(
				strings.Replace(recorded, "1798349013", now, 1)))
		}),
	)
	defer whereTheISSAt.Close()
	emitted := make(positions, 1)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- iss.NewCollector(iss.CollectorConfig{
			PositionInterval: 10 * time.Millisecond,
			Fetcher: iss.NewClient(iss.ClientConfig{
				PositionBaseURL: whereTheISSAt.URL,
				TLEBaseURL:      celestrak,
			}),
			TLEStore: iss.NewTLEStore(rdb),
			Emitter:  emitted,
			State:    &recordingState{},
		}).Run(ctx)
	}()
	for range 2 {
		select {
		case <-emitted:
		case <-ctx.Done():
			t.Fatal("no position")
		}
	}
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_ARestartDoesNotAskForTheOrbitAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		status   int
		answer   string
		isStored bool
	}{
		"after a download": {http.StatusOK, recordedTLE, true},
		"after a refusal":  {http.StatusForbidden, "blocked", false},
		"after an outage":  {http.StatusServiceUnavailable, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			rdb := testdb.Redis(t)
			celestrak, requests := orbitServer(t, tc.status, tc.answer)
			for range 4 {
				startAndStop(t, rdb, celestrak)
			}
			require.EqualValues(t, 1, requests.Load())

			tle, isStored, err := iss.NewTLEStore(rdb).Load(t.Context())
			require.NoError(t, err)
			require.Equal(t, tc.isStored, isStored)
			if isStored {
				require.Equal(t, recordedLine1, tle.Line1)
				require.Equal(t, recordedLine2, tle.Line2)
			}
		})
	}
}
