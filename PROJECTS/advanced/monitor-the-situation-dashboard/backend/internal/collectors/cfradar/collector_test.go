/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the answers of Radar to rows and events

One test uses the real client, repositories and tracker, with a Postgres in a
container. The others replace them with fakes.

Tests:
  A hijack is announced once, and not at all if it is stored already
  Outages and hijacks are stored as Radar reports them
  If one half cannot be stored, the poll has failed, but the other half counts
  A new hijack gets what AbuseIPDB knows, and nothing without an Enricher
  A lookup that is refused for hours does not hold up the polls

Connects to:
  collector.go - the code under test
  client_test.go - has newRadarServer()
  testdb.go - starts Postgres
*/

package cfradar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fakeFetcher struct {
	outages []outage.Outage
	hijacks cfradar.HijackBody

	mu    sync.Mutex
	polls int
}

func (f *fakeFetcher) FetchOutages(
	context.Context,
) ([]outage.Outage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls++
	return f.outages, nil
}

func (f *fakeFetcher) Polls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

func (f *fakeFetcher) FetchHijacks(
	context.Context,
	int,
) (cfradar.HijackBody, error) {
	return f.hijacks, nil
}

type fakeTracker struct {
	err     error
	tracked [][]outage.Outage
}

func (f *fakeTracker) Track(
	_ context.Context,
	outages []outage.Outage,
) (int64, error) {
	f.tracked = append(f.tracked, outages)
	return int64(len(outages)), f.err
}

type fakeRepo struct {
	hijackErr    error
	knownHijacks map[int64]bool
}

func (r *fakeRepo) UpsertHijack(_ context.Context, _ cfradar.HijackRow) error {
	return r.hijackErr
}

func (r *fakeRepo) KnownHijackIDs(
	_ context.Context,
	ids []int64,
) (map[int64]bool, error) {
	out := make(map[int64]bool)
	for _, id := range ids {
		if r.knownHijacks[id] {
			out[id] = true
		}
	}
	return out, nil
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

func (e *fakeEmitter) Events() []events.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]events.Event, len(e.events))
	copy(out, e.events)
	return out
}

type noopState struct{}

func (noopState) RecordSuccess(context.Context, string, int64) {}
func (noopState) RecordError(context.Context, string, string)  {}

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

type fakeEnricher struct {
	calls    int
	verdict  cfradar.Enrichment
	lastIP   string
	returnFn func(ip string) (cfradar.Enrichment, error)
}

func (e *fakeEnricher) Lookup(
	_ context.Context,
	ip string,
) (cfradar.Enrichment, error) {
	e.calls++
	e.lastIP = ip
	if e.returnFn != nil {
		return e.returnFn(ip)
	}
	return e.verdict, nil
}

func runUntil(t *testing.T, cfg cfradar.CollectorConfig, done func() bool) {
	t.Helper()
	if cfg.State == nil {
		cfg.State = noopState{}
	}
	if cfg.Outages == nil {
		cfg.Outages = &fakeTracker{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- cfradar.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_EmitsOnlyNewHijacks(t *testing.T) {
	now := time.Now().UTC()
	ftch := &fakeFetcher{
		hijacks: cfradar.HijackBody{Events: []cfradar.HijackEvent{
			{ID: 100, DetectedAt: now, StartedAt: now, Confidence: 9},
			{ID: 200, DetectedAt: now, StartedAt: now, Confidence: 8},
		}},
	}
	emt := &fakeEmitter{}

	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  ftch,
		Repo:     &fakeRepo{knownHijacks: map[int64]bool{200: true}},
		Emitter:  emt,
	}, func() bool { return len(emt.Events()) > 0 })

	for _, ev := range emt.Events() {
		require.Equal(t, events.TopicBGPHijack, ev.Topic)
		body, _ := json.Marshal(ev.Payload)
		require.Contains(t, string(body), `"id":100`)
	}
}

func TestCollector_StoresAndEmitsWhatRadarReports(t *testing.T) {
	const requestsPerPoll = 2
	var requests atomic.Int32
	srv := newRadarServer(t, &requests)
	defer srv.Close()
	db := testdb.New(t)
	repo := cfradar.NewRepo(db)
	outageRepo := outage.NewRepo(db, cfradar.Name)
	emt := &fakeEmitter{}
	enr := &fakeEnricher{verdict: cfradar.Enrichment{ISP: "Example"}}

	runUntil(t, cfradar.CollectorConfig{
		Interval: 10 * time.Millisecond,
		Fetcher: cfradar.NewClient(cfradar.ClientConfig{
			BaseURL: srv.URL, BearerToken: "test-token",
		}),
		Outages: outage.NewTracker(outage.TrackerConfig{
			Source: cfradar.Name, Repo: outageRepo, Emitter: emt,
		}),
		Repo:     repo,
		Emitter:  emt,
		Enricher: enr,
	}, func() bool { return requests.Load() > 2*requestsPerPoll })

	hijacks, err := repo.RecentHijacks(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, hijacks, 2)
	require.Equal(t, len(hijacks), enr.calls)
	require.EqualValues(t, 7700002, hijacks[0].ID)
	require.EqualValues(t, 4200000001, hijacks[0].HijackerASN)
	require.EqualValues(t, 10, hijacks[1].Confidence)

	outages, err := outageRepo.Recent(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, outages, 2)
	require.Contains(t, string(outages[1]), "CABLE_CUT")

	emitted := map[events.Topic][]string{}
	for _, ev := range emt.Events() {
		body, err := json.Marshal(ev.Payload)
		require.NoError(t, err)
		emitted[ev.Topic] = append(emitted[ev.Topic], string(body))
	}
	require.Empty(t, emitted[events.TopicInternetOutage])
	require.Len(t, emitted[events.TopicBGPHijack], 2)
	require.JSONEq(t, string(hijacks[1].Payload),
		emitted[events.TopicBGPHijack][0])
	require.Contains(t, emitted[events.TopicBGPHijack][0],
		`"confidenceScore":10`)
	require.Contains(t, emitted[events.TopicBGPHijack][0], `"enrichment"`)
}

func TestCollector_AFailureOfOneHalfRecordsStateAndSparesTheOther(
	t *testing.T,
) {
	now := time.Now().UTC()
	refused := errors.New("refused by the database")
	for name, tc := range map[string]struct {
		outages fakeTracker
		repo    fakeRepo
		hijacks bool
	}{
		"outages": {outages: fakeTracker{err: refused}, hijacks: true},
		"hijacks": {repo: fakeRepo{hijackErr: refused}},
	} {
		t.Run(name, func(t *testing.T) {
			outages := []outage.Outage{{ID: "out", StartDate: now}}
			fetcher := &fakeFetcher{
				outages: outages,
				hijacks: cfradar.HijackBody{
					Events: []cfradar.HijackEvent{{ID: 1, DetectedAt: now}},
				},
			}
			emt, state := &fakeEmitter{}, &recordingState{}

			runUntil(t, cfradar.CollectorConfig{
				Interval: 5 * time.Millisecond,
				Fetcher:  fetcher,
				Outages:  &tc.outages,
				Repo:     &tc.repo,
				Emitter:  emt,
				State:    state,
			}, func() bool { return fetcher.Polls() > 1 })

			require.Zero(t, state.successes)
			require.Contains(t, state.failures, refused.Error())
			require.Equal(t, outages, tc.outages.tracked[0])
			require.Equal(t, tc.hijacks, len(emt.Events()) > 0)
		})
	}
}

func TestCollector_EnrichesHijackPayloadWhenEnricherProvided(t *testing.T) {
	now := time.Now().UTC()
	ftch := &fakeFetcher{
		hijacks: cfradar.HijackBody{Events: []cfradar.HijackEvent{
			{
				ID:          501,
				DetectedAt:  now,
				StartedAt:   now,
				Confidence:  9,
				HijackerASN: 4242,
				Prefixes:    []string{"203.0.113.0/24"},
			},
		}},
	}
	repo := &fakeRepo{knownHijacks: map[int64]bool{}}
	emt := &fakeEmitter{}
	enr := &fakeEnricher{verdict: cfradar.Enrichment{
		Country:         "RU",
		AbuseConfidence: 95,
		ISP:             "ExampleNet",
	}}

	c := cfradar.NewCollector(cfradar.CollectorConfig{
		Interval:      30 * time.Millisecond,
		MinConfidence: 7,
		Fetcher:       ftch,
		Outages:       &fakeTracker{},
		Repo:          repo,
		Emitter:       emt,
		State:         noopState{},
		Enricher:      enr,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.GreaterOrEqual(t, enr.calls, 1)
	require.Equal(t, "203.0.113.0", enr.lastIP)

	var found bool
	for _, ev := range emt.Events() {
		if ev.Topic != events.TopicBGPHijack {
			continue
		}
		body, _ := json.Marshal(ev.Payload)
		require.Contains(t, string(body), `"country":"RU"`)
		require.Contains(t, string(body), `"abuse_confidence":95`)
		require.Contains(t, string(body), `"checked_ip":"203.0.113.0"`)
		found = true
	}
	require.True(t, found, "expected at least one hijack event with enrichment")
}

type abuseLookup struct{ *abuseipdb.Client }

func (a abuseLookup) Lookup(
	ctx context.Context,
	ip string,
) (cfradar.Enrichment, error) {
	v, err := a.Client.Lookup(ctx, ip)
	return cfradar.Enrichment{Country: v.CountryCode}, err
}

func TestCollector_KeepsPollingWhileTheEnrichmentIsRefused(t *testing.T) {
	refusing := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "54000")
			w.WriteHeader(http.StatusTooManyRequests)
		}),
	)
	defer refusing.Close()
	now := time.Now().UTC()
	fetcher := &fakeFetcher{hijacks: cfradar.HijackBody{
		Events: []cfradar.HijackEvent{
			{ID: 1, DetectedAt: now, Prefixes: []string{"203.0.113.0/24"}},
			{ID: 2, DetectedAt: now, Prefixes: []string{"198.51.100.0/24"}},
		},
	}}

	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  fetcher,
		Repo:     &fakeRepo{},
		Emitter:  &fakeEmitter{},
		Enricher: abuseLookup{abuseipdb.NewClient(
			abuseipdb.ClientConfig{BaseURL: refusing.URL, APIKey: "k"})},
	}, func() bool { return fetcher.Polls() > 5 })
}

func TestCollector_HijackEmitsRawWhenNoEnricher(t *testing.T) {
	now := time.Now().UTC()
	ftch := &fakeFetcher{
		hijacks: cfradar.HijackBody{Events: []cfradar.HijackEvent{
			{
				ID:         777,
				DetectedAt: now,
				StartedAt:  now,
				Confidence: 9,
				Prefixes:   []string{"198.51.100.0/24"},
			},
		}},
	}
	repo := &fakeRepo{knownHijacks: map[int64]bool{}}
	emt := &fakeEmitter{}

	c := cfradar.NewCollector(cfradar.CollectorConfig{
		Interval:      30 * time.Millisecond,
		MinConfidence: 7,
		Fetcher:       ftch,
		Outages:       &fakeTracker{},
		Repo:          repo,
		Emitter:       emt,
		State:         noopState{},
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	for _, ev := range emt.Events() {
		if ev.Topic != events.TopicBGPHijack {
			continue
		}
		body, _ := json.Marshal(ev.Payload)
		require.NotContains(t, string(body), `"enrichment"`)
	}
}
