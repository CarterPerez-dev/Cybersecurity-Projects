/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the feed of USGS to rows and events

The rows are in a Postgres in a container. The feeds are made up, or they are a
recorded one in which a time, an ID or a magnitude is changed.

Tests:
  New quakes and new magnitudes are announced, each of them once
  A quake keeps its ID when USGS prefers another one, wherever its ID is listed
  Two quakes that turn out to be one are joined without an event
  A feed that stands still fails the poll, but its quakes are announced
  A quake that cannot be stored fails the poll and holds up no other

Connects to:
  collector.go, repo.go - the code under test
  client.go - reads the recorded feed
  testdb.go - starts Postgres
*/

package usgs_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

func feedOf(quakes ...usgs.Feature) usgs.Feed {
	feed := usgs.Feed{Features: quakes}
	feed.Metadata.Generated = time.Now().UnixMilli()
	return feed
}

func quake(id string, mag float64) usgs.Feature {
	return usgs.Feature{
		ID: id,
		Properties: usgs.Properties{
			Mag: &mag, Place: "test", Time: time.Now().UnixMilli(),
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
		feedOf(quake("a", 6.3), quake("b", 6.46)),
		feedOf(quake("a", 7.1), quake("b", 6.5)),
		feedOf(quake("c", 3), quake("a", 7.1), quake("b", 6.5)),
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

	stored, err := repo.RecentByTime(context.Background(), 5)
	require.NoError(t, err)
	magnitudes := map[string]float64{}
	for _, row := range stored {
		magnitudes[row.ID] = row.Mag
	}
	require.InDeltaMapValues(t,
		map[string]float64{"a": 7.1, "b": 6.5, "c": 3}, magnitudes, 0.0001)
}

func TestCollector_AFeedThatStandsStillIsAnErrorButItsQuakesCount(
	t *testing.T,
) {
	recorded, err := os.ReadFile("testdata/2_5_day_december.geojson")
	require.NoError(t, err)
	var polls atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			polls.Add(1)
			_, _ = w.Write(recorded)
		}),
	)
	defer srv.Close()
	emitter, state := &fakeEmitter{}, &recordingState{}
	runUntil(t, usgs.CollectorConfig{
		Fetcher: usgs.NewClient(usgs.ClientConfig{BaseURL: srv.URL}),
		Repo:    usgs.NewRepo(testdb.New(t)),
		Emitter: emitter,
		State:   state,
	}, func() bool { return polls.Load() > 2 })

	require.Zero(t, state.successes)
	require.Contains(t, state.failures[0], "since 2026-12-26T15:14:56Z")
	require.Len(t, emitter.Quakes(t), 3)
}

func TestCollector_AQuakeKeepsTheIDUnderWhichItIsStored(t *testing.T) {
	const first, preferred = "us7000u8i9", "aka2026zmlkgb"
	recorded, err := os.ReadFile("testdata/2_5_day_december.geojson")
	require.NoError(t, err)
	tenMinutesAgo := time.Now().Add(-10 * time.Minute).UnixMilli()
	renamed := strings.Replace(string(recorded),
		"1798298096000", strconv.FormatInt(tenMinutesAgo, 10), 1)
	reported := strings.NewReplacer(
		","+first+","+preferred+",", ","+first+",",
		`"id": "`+preferred, `"id": "`+first,
	).Replace(renamed)
	revised := strings.Replace(renamed, `"mag": 4,`, `"mag": 4.4,`, 1)

	answers := []string{reported, renamed, revised}
	var polls atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			answer := min(int(polls.Add(1)), len(answers))
			_, _ = w.Write([]byte(answers[answer-1]))
		}),
	)
	defer srv.Close()
	repo := usgs.NewRepo(testdb.New(t))
	emitter, state := &fakeEmitter{}, &recordingState{}
	runUntil(t, usgs.CollectorConfig{
		Fetcher: usgs.NewClient(usgs.ClientConfig{BaseURL: srv.URL}),
		Repo:    repo,
		Emitter: emitter,
		State:   state,
	}, func() bool { return int(polls.Load()) > len(answers)+1 })

	require.Positive(t, state.successes)
	require.Equal(t, []string{
		"us7000u8mq M5.1", "nm60629736 M3.67", first + " M4", first + " M4.4",
	}, emitter.Quakes(t))
	stored, err := repo.RecentByTime(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, stored, 3)
	require.Equal(t, first, stored[2].ID)
	require.InDelta(t, 4.4, stored[2].Mag, 0.0001)
	var payload usgs.Feature
	require.NoError(t, json.Unmarshal(stored[2].Payload, &payload))
	require.Equal(t, first, payload.ID)
	require.Contains(t, payload.Properties.URL, preferred)
}

func TestCollector_FindsTheStoredIDWhereverItIsListed(t *testing.T) {
	renamed := quake("newest", 5)
	renamed.Properties.IDs = ",new,stored,newest,"
	fetcher := &fakeFetcher{feeds: []usgs.Feed{
		feedOf(quake("stored", 5)), feedOf(renamed),
	}}
	repo := usgs.NewRepo(testdb.New(t))
	emitter := &fakeEmitter{}
	runUntil(t, usgs.CollectorConfig{
		Fetcher: fetcher, Repo: repo, Emitter: emitter,
		State: &recordingState{},
	}, func() bool { return fetcher.Polls() > 3 })

	require.Equal(t, []string{"stored M5"}, emitter.Quakes(t))
	stored, err := repo.RecentByTime(t.Context(), 10)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.Equal(t, "stored", stored[0].ID)
}

func TestCollector_JoinsQuakesThatTurnOutToBeOne(t *testing.T) {
	one, other := quake("a", 5), quake("b", 5)
	joined := quake("b", 5)
	joined.Properties.IDs = ",a,b,"
	fetcher := &fakeFetcher{feeds: []usgs.Feed{
		feedOf(one, other), feedOf(joined),
	}}
	repo := usgs.NewRepo(testdb.New(t))
	emitter, state := &fakeEmitter{}, &recordingState{}
	runUntil(t, usgs.CollectorConfig{
		Fetcher: fetcher, Repo: repo, Emitter: emitter, State: state,
	}, func() bool { return fetcher.Polls() > 4 })

	require.Positive(t, state.successes)
	require.Equal(t, []string{"a M5", "b M5"}, emitter.Quakes(t))
	stored, err := repo.RecentByTime(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.Equal(t, "b", stored[0].ID)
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

func TestCollector_AQuakeThatIsNotStoredHoldsUpNoOther(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`ALTER TABLE earthquakes ADD CHECK (id <> 'refused')`)
	require.NoError(t, err)
	fetcher := &fakeFetcher{feeds: []usgs.Feed{
		feedOf(quake("refused", 6), quake("a", 5)),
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
	require.Equal(t, []string{"a M5"}, emitter.Quakes(t))
}

func TestCollector_StoreErrorRecordsState(t *testing.T) {
	db := testdb.New(t)
	require.NoError(t, db.Close())
	fetcher := &fakeFetcher{feeds: []usgs.Feed{feedOf(quake("a", 6.3))}}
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
