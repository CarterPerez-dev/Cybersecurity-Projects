// ©AngelaMos | 2026
// collector_test.go

package usgs_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fakeFetcher struct {
	feeds []usgs.Feed
	err   error

	mu    sync.Mutex
	polls int
}

func (f *fakeFetcher) Fetch(_ context.Context) (usgs.Feed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	current := min(f.polls, len(f.feeds)-1)
	f.polls++
	if f.err != nil {
		return usgs.Feed{}, f.err
	}
	return f.feeds[current], nil
}

func (f *fakeFetcher) Polls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

type fakeEmitter struct {
	mu     sync.Mutex
	events []events.Event
}

func (e *fakeEmitter) Emit(ev events.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *fakeEmitter) Quakes(t *testing.T) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	quakes := []string{}
	for _, ev := range e.events {
		require.Equal(t, events.TopicEarthquake, ev.Topic)
		require.Equal(t, usgs.Name, ev.Source)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var quake usgs.Feature
		require.NoError(t, json.Unmarshal(raw, &quake))
		quakes = append(quakes, describe(quake))
	}
	return quakes
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	failures  []string
}

func (s *recordingState) RecordSuccess(_ context.Context, _ string, _ int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *recordingState) RecordError(_ context.Context, _, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, msg)
}

func quake(id string, mag float64) usgs.Feature {
	return usgs.Feature{
		ID: id,
		Properties: usgs.Properties{
			Mag: mag, Place: "test", Time: time.Now().UnixMilli(),
		},
		Geometry: usgs.Geometry{Coordinates: []float64{-120, 49, 5}},
	}
}

func describe(f usgs.Feature) string {
	mag, _ := json.Marshal(f.Properties.Mag)
	return f.ID + " M" + string(mag)
}

func runUntil(t *testing.T, cfg usgs.CollectorConfig, done func() bool) {
	t.Helper()
	cfg.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- usgs.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_EmitsNewQuakesAndRevisedMagnitudes(t *testing.T) {
	fetcher := &fakeFetcher{feeds: []usgs.Feed{
		{Features: []usgs.Feature{quake("a", 6.3), quake("b", 6.46)}},
		{Features: []usgs.Feature{quake("a", 7.1), quake("b", 6.5)}},
		{Features: []usgs.Feature{
			quake("c", 3), quake("a", 7.1), quake("b", 6.5),
		}},
	}}
	repo := usgs.NewRepo(testdb.New(t))
	emitter, state := &fakeEmitter{}, &recordingState{}

	runUntil(t, usgs.CollectorConfig{
		Fetcher: fetcher, Repo: repo, Emitter: emitter, State: state,
	}, func() bool { return fetcher.Polls() > 5 })

	require.Equal(t,
		[]string{"a M6.3", "b M6.46", "a M7.1", "b M6.5", "c M3"},
		emitter.Quakes(t))
	require.Positive(t, state.successes)

	stored, err := repo.RecentByMag(context.Background(), 5)
	require.NoError(t, err)
	require.Len(t, stored, 3)
	require.InDelta(t, 7.1, stored[0].Mag, 0.0001)
}

func TestCollector_FetchErrorRecordsState(t *testing.T) {
	fetcher := &fakeFetcher{err: errors.New("upstream 503")}
	emitter, state := &fakeEmitter{}, &recordingState{}

	runUntil(t, usgs.CollectorConfig{
		Fetcher: fetcher, Emitter: emitter, State: state,
	}, func() bool { return fetcher.Polls() > 1 })

	require.Zero(t, state.successes)
	require.Contains(t, state.failures, "upstream 503")
	require.Empty(t, emitter.Quakes(t))
}

func TestCollector_StoreErrorRecordsState(t *testing.T) {
	db := testdb.New(t)
	require.NoError(t, db.Close())
	fetcher := &fakeFetcher{feeds: []usgs.Feed{
		{Features: []usgs.Feature{quake("a", 6.3)}},
	}}
	emitter, state := &fakeEmitter{}, &recordingState{}

	runUntil(t, usgs.CollectorConfig{
		Fetcher: fetcher,
		Repo:    usgs.NewRepo(db),
		Emitter: emitter,
		State:   state,
	}, func() bool { return fetcher.Polls() > 1 })

	require.Zero(t, state.successes)
	require.NotEmpty(t, state.failures)
	require.Empty(t, emitter.Quakes(t))
}
