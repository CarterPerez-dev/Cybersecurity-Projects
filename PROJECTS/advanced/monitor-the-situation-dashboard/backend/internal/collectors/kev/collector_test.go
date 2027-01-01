/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the catalog of CISA to rows and events

The rows are in a Postgres in a container. The catalogs are a recorded one, in
which an entry, a date or the name of a field is changed.

Tests:
  Every entry that is added is announced, wherever it is in the catalog, and one
    that changes is only stored
  A catalog that is more than 30 days old fails the poll, but is stored
  A catalog in another format fails the poll and announces nothing

Connects to:
  collector.go, repo.go - the code under test
  client.go - reads the changed catalogs
  client_test.go - has recorded() and answering()
  testdb.go - starts Postgres
*/

package kev_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type stubFetcher struct {
	mu       sync.Mutex
	catalogs []kev.Catalog
	polls    int
}

func (s *stubFetcher) FetchCatalog(context.Context) (kev.Catalog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := min(s.polls, len(s.catalogs)-1)
	s.polls++
	return s.catalogs[current], nil
}

func (s *stubFetcher) Polls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.polls
}

type stubEmitter struct {
	mu     sync.Mutex
	events []events.Event
}

func (e *stubEmitter) Emit(ev events.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *stubEmitter) IDs(t *testing.T) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := []string{}
	for _, ev := range e.events {
		require.Equal(t, events.TopicKEVAdded, ev.Topic)
		require.Equal(t, kev.Name, ev.Source)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var entry kev.Vulnerability
		require.NoError(t, json.Unmarshal(raw, &entry))
		ids = append(ids, entry.CveID)
	}
	return ids
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	failures  []string
}

func (s *recordingState) RecordSuccess(context.Context, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *recordingState) RecordError(_ context.Context, _, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, msg)
}

func (s *recordingState) HasFailed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.failures) > 0
}

func (s *recordingState) HasPolled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes+len(s.failures) > 0
}

func releasedAt(t *testing.T, at time.Time) string {
	t.Helper()
	const release = "2026-12-23T17:48:01.4745Z"
	catalog := recorded(t)
	require.Contains(t, catalog, release)
	return strings.Replace(
		catalog, release, at.UTC().Format(time.RFC3339Nano), 1)
}

func runUntil(t *testing.T, cfg kev.CollectorConfig, done func() bool) {
	t.Helper()
	if cfg.Interval == 0 {
		cfg.Interval = 10 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- kev.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_AnnouncesAdditionsAndStoresChanges(t *testing.T) {
	var first kev.Catalog
	require.NoError(t, json.Unmarshal([]byte(recorded(t)), &first))
	require.Greater(t, len(first.Vulnerabilities), 1)
	require.Equal(t,
		"Unknown", first.Vulnerabilities[0].KnownRansomwareCampaignUse)

	const atTheTop, atTheEnd = "CVE-2026-99999", "CVE-2026-99998"
	second := first
	second.Vulnerabilities = slices.Concat(
		[]kev.Vulnerability{{CveID: atTheTop, DateAdded: "2026-12-28"}},
		first.Vulnerabilities,
		[]kev.Vulnerability{{CveID: atTheEnd, DateAdded: "2026-12-28"}},
	)
	second.Vulnerabilities[1].KnownRansomwareCampaignUse = "Known"

	repo := kev.NewRepo(testdb.New(t))
	fetcher := &stubFetcher{catalogs: []kev.Catalog{first, second}}
	emitter := &stubEmitter{}
	runUntil(t, kev.CollectorConfig{
		Fetcher: fetcher,
		Repo:    repo,
		Emitter: emitter,
		State:   &recordingState{},
	}, func() bool { return fetcher.Polls() > 3 })

	require.Equal(t, []string{atTheTop, atTheEnd}, emitter.IDs(t))
	stored, err := repo.RecentByDateAdded(context.Background(), 100)
	require.NoError(t, err)
	require.Len(t, stored, len(second.Vulnerabilities))
	require.Equal(t, atTheTop, stored[0].CveID)
	require.Equal(t, atTheEnd, stored[1].CveID)
	require.Equal(t, first.Vulnerabilities[0].CveID, stored[2].CveID)
	require.Equal(t, "Known", stored[2].RansomwareUse)
	require.Contains(t, string(stored[2].Payload), `"Known"`)
}

func TestCollector_AnOldCatalogIsAnErrorButItsEntriesCount(t *testing.T) {
	const week = 7 * 24 * time.Hour
	current := time.Now().UTC().Add(-4 * week)
	old := current.Add(-week)
	for name, tc := range map[string]struct {
		catalog string
		failure string
	}{
		"released four weeks ago": {catalog: releasedAt(t, current)},
		"released five weeks ago": {
			catalog: releasedAt(t, old),
			failure: "no release since " + old.Format(time.RFC3339),
		},
		"without a date": {
			catalog: strings.Replace(
				recorded(t), `"dateReleased"`, `"renamed"`, 1),
			failure: "no release since 0001-01-01T00:00:00Z",
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo, state := kev.NewRepo(testdb.New(t)), &recordingState{}
			runUntil(t, kev.CollectorConfig{
				Interval: time.Hour,
				Fetcher:  answering(t, tc.catalog),
				Repo:     repo,
				Emitter:  &stubEmitter{},
				State:    state,
			}, state.HasPolled)

			if tc.failure == "" {
				require.Empty(t, state.failures)
			} else {
				require.Zero(t, state.successes)
				require.Contains(t, state.failures[0], tc.failure)
			}
			stored, err := repo.RecentByDateAdded(t.Context(), 10)
			require.NoError(t, err)
			require.Len(t, stored, 3)
		})
	}
}

func TestCollector_ACatalogInAnotherFormatIsAFailureAndNoNews(t *testing.T) {
	usual := releasedAt(t, time.Now())
	renamed := strings.ReplaceAll(usual, `"cveID"`, `"cve"`)
	var polls atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			answer := usual
			if polls.Add(1) > 1 {
				answer = renamed
			}
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	repo := kev.NewRepo(testdb.New(t))
	emitter, state := &stubEmitter{}, &recordingState{}
	runUntil(t, kev.CollectorConfig{
		Fetcher: kev.NewClient(kev.ClientConfig{URL: srv.URL}),
		Repo:    repo,
		Emitter: emitter,
		State:   state,
	}, state.HasFailed)

	require.Equal(t, 1, state.successes)
	require.Contains(t, state.failures[0], "all 3 entries are incomplete")
	require.Empty(t, emitter.IDs(t))
	stored, err := repo.RecentByDateAdded(context.Background(), 100)
	require.NoError(t, err)
	require.Len(t, stored, 3)
	require.Equal(t, "CVE-2026-156442", stored[0].CveID)
}
