// ©AngelaMos | 2026
// collector_test.go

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
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fakeFetcher struct {
	hijacks cfradar.HijackBody

	mu      sync.Mutex
	outages cfradar.OutageResultBody
	polls   int
}

func (f *fakeFetcher) FetchOutages(
	context.Context,
) (cfradar.OutageResultBody, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls++
	return f.outages, nil
}

func (f *fakeFetcher) Serve(annotations ...cfradar.OutageAnnotation) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outages.Annotations = annotations
	f.polls = 0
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

type fakeRepo struct {
	outageErr error
	hijackErr error

	mu            sync.Mutex
	outageUpserts int
	hijackUpserts int
	knownOutages  map[string]bool
	knownHijacks  map[int64]bool
}

func (r *fakeRepo) UpsertOutage(_ context.Context, _ cfradar.OutageRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outageUpserts++
	return r.outageErr
}

func (r *fakeRepo) UpsertHijack(_ context.Context, _ cfradar.HijackRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hijackUpserts++
	return r.hijackErr
}

func (r *fakeRepo) KnownOutages(
	_ context.Context,
	ids []string,
) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, id := range ids {
		if r.knownOutages[id] {
			out[id] = true
		}
	}
	return out, nil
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- cfradar.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_OnlyEmitsNetNew(t *testing.T) {
	now := time.Now().UTC()
	ftch := &fakeFetcher{
		outages: cfradar.OutageResultBody{
			Annotations: []cfradar.OutageAnnotation{
				{ID: "out-known", StartDate: now},
				{ID: "out-new", StartDate: now},
			},
		},
		hijacks: cfradar.HijackBody{Events: []cfradar.HijackEvent{
			{ID: 100, DetectedAt: now, StartedAt: now, Confidence: 9},
			{ID: 200, DetectedAt: now, StartedAt: now, Confidence: 8},
		}},
	}
	repo := &fakeRepo{
		knownOutages: map[string]bool{"out-known": true},
		knownHijacks: map[int64]bool{200: true},
	}
	emt := &fakeEmitter{}

	c := cfradar.NewCollector(cfradar.CollectorConfig{
		Interval:      30 * time.Millisecond,
		MinConfidence: 7,
		Fetcher:       ftch,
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

	evs := emt.Events()

	var outageEvents, hijackEvents int
	for _, ev := range evs {
		switch ev.Topic {
		case events.TopicInternetOutage:
			outageEvents++
			body, _ := json.Marshal(ev.Payload)
			require.Contains(t, string(body), "out-new")
			require.NotContains(t, string(body), "out-known")
		case events.TopicBGPHijack:
			hijackEvents++
			body, _ := json.Marshal(ev.Payload)
			require.Contains(t, string(body), "100")
		}
	}
	require.GreaterOrEqual(t, outageEvents, 1)
	require.GreaterOrEqual(t, hijackEvents, 1)
}

func TestCollector_StoresAndEmitsWhatRadarReports(t *testing.T) {
	const requestsPerPoll = 2
	var requests atomic.Int32
	srv := newRadarServer(t, &requests)
	defer srv.Close()
	repo := cfradar.NewRepo(testdb.New(t))
	emt := &fakeEmitter{}
	enr := &fakeEnricher{verdict: cfradar.Enrichment{ISP: "Example"}}

	runUntil(t, cfradar.CollectorConfig{
		Interval: 10 * time.Millisecond,
		Fetcher: cfradar.NewClient(cfradar.ClientConfig{
			BaseURL: srv.URL, BearerToken: "test-token",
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

	outages, err := repo.RecentOutages(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, outages, 2)
	require.Equal(t, "CABLE_CUT", outages[1].Cause)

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

func TestCollector_AnnouncesNewOutagesAndTheirEnd(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	started, ended := now.AddDate(0, 0, -20), now.Add(-time.Hour)
	repo := cfradar.NewRepo(testdb.New(t))
	fetcher, emt := &fakeFetcher{}, &fakeEmitter{}

	poll := func(annotations ...cfradar.OutageAnnotation) []string {
		t.Helper()
		before := len(emt.Events())
		fetcher.Serve(annotations...)
		runUntil(t, cfradar.CollectorConfig{
			Interval: 5 * time.Millisecond,
			Fetcher:  fetcher,
			Repo:     repo,
			Emitter:  emt,
		}, func() bool { return fetcher.Polls() > 3 })

		announced := []string{}
		for _, ev := range emt.Events()[before:] {
			require.Equal(t, events.TopicInternetOutage, ev.Topic)
			raw, ok := ev.Payload.(json.RawMessage)
			require.True(t, ok)
			var outage cfradar.OutageAnnotation
			require.NoError(t, json.Unmarshal(raw, &outage))
			state := "active"
			if outage.EndDate != nil {
				state = "ended"
			}
			announced = append(announced, outage.ID+" "+state)
		}
		return announced
	}

	long := cfradar.OutageAnnotation{ID: "long", StartDate: started}
	recent := cfradar.OutageAnnotation{
		ID: "recent", StartDate: now.Add(-2 * time.Hour),
	}
	require.Equal(t, []string{"recent active"}, poll(long, recent))

	long.EndDate, long.Reason = &ended, "CABLE_CUT"
	require.Equal(t, []string{"long ended"}, poll(long, recent))

	recent.Reason = "WEATHER"
	require.Empty(t, poll(long, recent))

	stored, err := repo.RecentOutages(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, stored, 2)
	require.Equal(t, "WEATHER", stored[0].Cause)
	require.Nil(t, stored[0].EndedAt)
	require.Equal(t, "CABLE_CUT", stored[1].Cause)
	require.True(t, ended.Equal(*stored[1].EndedAt))
}

func TestCollector_StoreErrorRecordsState(t *testing.T) {
	now := time.Now().UTC()
	refused := errors.New("refused by the database")
	for topic, repo := range map[events.Topic]*fakeRepo{
		events.TopicInternetOutage: {outageErr: refused},
		events.TopicBGPHijack:      {hijackErr: refused},
	} {
		t.Run(string(topic), func(t *testing.T) {
			fetcher := &fakeFetcher{hijacks: cfradar.HijackBody{
				Events: []cfradar.HijackEvent{{ID: 1, DetectedAt: now}},
			}}
			fetcher.Serve(cfradar.OutageAnnotation{ID: "out", StartDate: now})
			emt, state := &fakeEmitter{}, &recordingState{}

			runUntil(t, cfradar.CollectorConfig{
				Interval: 5 * time.Millisecond,
				Fetcher:  fetcher,
				Repo:     repo,
				Emitter:  emt,
				State:    state,
			}, func() bool { return fetcher.Polls() > 1 })

			require.Zero(t, state.successes)
			require.Contains(t, state.failures, refused.Error())
			require.NotEmpty(t, emt.Events())
			for _, ev := range emt.Events() {
				require.NotEqual(t, topic, ev.Topic)
			}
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

func TestCollector_RepeatedTickIsIdempotent(t *testing.T) {
	now := time.Now().UTC()
	ftch := &fakeFetcher{
		outages: cfradar.OutageResultBody{
			Annotations: []cfradar.OutageAnnotation{
				{ID: "out-x", StartDate: now},
			},
		},
	}
	emit := &fakeEmitter{}

	known := map[string]bool{}
	repo := &fakeRepo{knownOutages: known}

	c := cfradar.NewCollector(cfradar.CollectorConfig{
		Interval:      20 * time.Millisecond,
		MinConfidence: 7,
		Fetcher:       ftch,
		Repo:          repo,
		Emitter:       emit,
		State:         noopState{},
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		25*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)
	known["out-x"] = true

	emit2 := &fakeEmitter{}
	c2 := cfradar.NewCollector(cfradar.CollectorConfig{
		Interval:      20 * time.Millisecond,
		MinConfidence: 7,
		Fetcher:       ftch,
		Repo:          repo,
		Emitter:       emit2,
		State:         noopState{},
	})
	ctx2, cancel2 := context.WithTimeout(
		context.Background(),
		25*time.Millisecond,
	)
	defer cancel2()
	_ = c2.Run(ctx2)

	for _, ev := range emit2.Events() {
		require.NotEqual(
			t,
			events.TopicInternetOutage,
			ev.Topic,
			"should not re-emit known outage",
		)
	}
}
