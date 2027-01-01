/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the answers of Radar to rows and events

One test uses the real client, repositories and tracker, with a Postgres in a
container. The others replace them with fakes.

Tests:
  A hijack is announced once, and not at all if it is stored already
  Outages and hijacks are stored as Radar reports them
  If the outages or a hijack cannot be stored, the poll has failed, but all the
    rest counts
  A hijack gets what AbuseIPDB knows, and nothing without an Enricher
  After a failed lookup every poll tries again, once, until there is an answer
  Lookups that keep failing are logged once, and again after they have worked
  A lookup that is refused for hours does not hold up the polls

Connects to:
  collector.go - the code under test
  client_test.go - has newRadarServer()
  testdb.go - starts Postgres
*/

package cfradar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
	atPoll  map[int]cfradar.HijackEvent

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
	if hijack, isNew := f.atPoll[f.Polls()]; isNew {
		f.hijacks.Events = append(f.hijacks.Events, hijack)
	}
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

type payload map[string]any

var errRefused = errors.New("refused by the database")

type fakeRepo struct {
	refusedID int64
	hijacks   map[int64]payload
}

func (r *fakeRepo) UpsertHijack(
	_ context.Context,
	h cfradar.HijackRow,
) error {
	if h.ID == r.refusedID {
		return errRefused
	}
	if r.hijacks == nil {
		r.hijacks = map[int64]payload{}
	}
	stored := r.hijacks[h.ID]
	if err := json.Unmarshal(h.Payload, &stored); err != nil {
		return err
	}
	r.hijacks[h.ID] = stored
	return nil
}

func (r *fakeRepo) KnownHijacks(
	_ context.Context,
	ids []int64,
) (map[int64]bool, error) {
	known := map[int64]bool{}
	for _, id := range ids {
		if stored, isKnown := r.hijacks[id]; isKnown {
			known[id] = stored["enrichment"] != nil
		}
	}
	return known, nil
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
	verdict cfradar.Enrichment
	refuses []int
	asked   []string
}

func (e *fakeEnricher) Lookup(
	_ context.Context,
	ip string,
) (cfradar.Enrichment, error) {
	e.asked = append(e.asked, ip)
	if slices.Contains(e.refuses, len(e.asked)) {
		return cfradar.Enrichment{}, errors.New("lookup refused")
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

func hijack(id int64, prefix string) cfradar.HijackEvent {
	now := time.Now().UTC()
	return cfradar.HijackEvent{
		ID: id, DetectedAt: now, StartedAt: now, Confidence: 9,
		Prefixes: []string{prefix},
	}
}

func reported(hijacks ...cfradar.HijackEvent) *fakeFetcher {
	return &fakeFetcher{hijacks: cfradar.HijackBody{Events: hijacks}}
}

func announced(t *testing.T, emitter *fakeEmitter) []payload {
	t.Helper()
	payloads := []payload{}
	for _, ev := range emitter.Events() {
		require.Equal(t, events.TopicBGPHijack, ev.Topic)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var sent payload
		require.NoError(t, json.Unmarshal(raw, &sent))
		payloads = append(payloads, sent)
	}
	return payloads
}

func TestCollector_AnnouncesAHijackOnce(t *testing.T) {
	fetcher, emitter := reported(
		hijack(100, "198.51.100.0/24"), hijack(200, "203.0.113.0/24"),
	), &fakeEmitter{}

	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  fetcher,
		Repo:     &fakeRepo{hijacks: map[int64]payload{200: {}}},
		Emitter:  emitter,
	}, func() bool { return fetcher.Polls() > 3 })

	sent := announced(t, emitter)
	require.Len(t, sent, 1)
	require.InDelta(t, 100, sent[0]["id"], 0)
	require.NotContains(t, sent[0], "enrichment")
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
	enr := &fakeEnricher{
		verdict: cfradar.Enrichment{ISP: "Example"}, refuses: []int{1},
	}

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
	}, func() bool { return requests.Load() > 3*requestsPerPoll })

	hijacks, err := repo.RecentHijacks(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, hijacks, 2)
	require.Equal(t,
		[]string{"203.0.113.0", "203.0.113.0", "198.51.100.0"}, enr.asked)
	require.EqualValues(t, 7700002, hijacks[0].ID)
	require.EqualValues(t, 4200000001, hijacks[0].HijackerASN)
	require.EqualValues(t, 10, hijacks[1].Confidence)
	for _, stored := range hijacks {
		require.Contains(t, string(stored.Payload), `"isp": "Example"`)
	}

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
	require.Contains(t, emitted[events.TopicBGPHijack][0],
		`"confidenceScore":10`)
}

func TestCollector_AFailureRecordsStateAndSparesEverythingElse(
	t *testing.T,
) {
	for name, tc := range map[string]struct {
		outages   fakeTracker
		repo      fakeRepo
		announced []float64
	}{
		"outages": {
			outages: fakeTracker{err: errRefused}, announced: []float64{1, 2},
		},
		"the first hijack": {
			repo: fakeRepo{refusedID: 1}, announced: []float64{2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			outages := []outage.Outage{{ID: "out", StartDate: time.Now()}}
			fetcher := reported(
				hijack(1, "198.51.100.0/24"), hijack(2, "203.0.113.0/24"))
			fetcher.outages = outages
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
			require.Contains(t, state.failures, errRefused.Error())
			require.Equal(t, outages, tc.outages.tracked[0])
			ids := []float64{}
			for _, sent := range announced(t, emt) {
				ids = append(ids, sent["id"].(float64))
			}
			require.Equal(t, tc.announced, ids)
		})
	}
}

func TestCollector_AHijackGetsWhatIsKnownAboutItsFirstPrefix(t *testing.T) {
	fetcher, repo := reported(hijack(501, "203.0.113.0/24")), &fakeRepo{}
	emitter := &fakeEmitter{}
	enricher := &fakeEnricher{verdict: cfradar.Enrichment{
		Country: "RU", AbuseConfidence: 95, ISP: "ExampleNet",
	}}
	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  fetcher,
		Repo:     repo,
		Emitter:  emitter,
		Enricher: enricher,
	}, func() bool { return fetcher.Polls() > 3 })

	require.Equal(t, []string{"203.0.113.0"}, enricher.asked)
	enrichment := map[string]any{
		"country": "RU", "abuse_confidence": 95.0, "isp": "ExampleNet",
		"checked_ip": "203.0.113.0",
	}
	sent := announced(t, emitter)
	require.Len(t, sent, 1)
	require.Equal(t, enrichment, sent[0]["enrichment"])
	require.Equal(t, enrichment, repo.hijacks[501]["enrichment"])
}

func TestCollector_TriesOneLookupPerPollUntilThereIsAnAnswer(t *testing.T) {
	fetcher, repo := reported(
		hijack(1, "203.0.113.0/24"), hijack(2, "198.51.100.0/24"),
	), &fakeRepo{}
	fetcher.atPoll = map[int]cfradar.HijackEvent{5: hijack(3, "192.0.2.0/24")}
	emitter, enricher := &fakeEmitter{}, &fakeEnricher{refuses: []int{1, 2, 5}}
	var logged bytes.Buffer
	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  fetcher,
		Repo:     repo,
		Emitter:  emitter,
		Enricher: enricher,
		Logger:   slog.New(slog.NewTextHandler(&logged, nil)),
	}, func() bool { return fetcher.Polls() > 8 })

	require.Equal(t, []string{
		"203.0.113.0", "203.0.113.0", "203.0.113.0", "198.51.100.0",
		"192.0.2.0", "192.0.2.0",
	}, enricher.asked)
	require.Equal(t, map[string]any{"checked_ip": "203.0.113.0"},
		repo.hijacks[1]["enrichment"])
	require.Equal(t, map[string]any{"checked_ip": "192.0.2.0"},
		repo.hijacks[3]["enrichment"])
	require.Len(t, announced(t, emitter), 3)
	require.Equal(t, 2,
		strings.Count(logged.String(), "lookup refused"), logged.String())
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
	fetcher := reported(
		hijack(1, "203.0.113.0/24"), hijack(2, "198.51.100.0/24"))

	runUntil(t, cfradar.CollectorConfig{
		Interval: 5 * time.Millisecond,
		Fetcher:  fetcher,
		Repo:     &fakeRepo{},
		Emitter:  &fakeEmitter{},
		Enricher: abuseLookup{abuseipdb.NewClient(
			abuseipdb.ClientConfig{BaseURL: refusing.URL, APIKey: "k"})},
	}, func() bool { return fetcher.Polls() > 5 })
}
