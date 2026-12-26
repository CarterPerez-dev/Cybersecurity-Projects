// ©AngelaMos | 2026
// collector_test.go

package gdelt_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type fakeFetcher struct {
	mu      sync.Mutex
	calls   int
	buckets map[string][]gdelt.ThemeBucket
	err     error
}

func (f *fakeFetcher) FetchTheme(
	_ context.Context,
	theme string,
) ([]gdelt.ThemeBucket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.buckets[theme], nil
}

type fakeRepo struct {
	err error

	mu      sync.Mutex
	inserts []gdelt.SpikeRow
	seen    map[string]struct{}
}

func (r *fakeRepo) Insert(_ context.Context, row gdelt.SpikeRow) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return false, r.err
	}
	if r.seen == nil {
		r.seen = map[string]struct{}{}
	}
	if _, ok := r.seen[row.ID]; ok {
		return false, nil
	}
	r.seen[row.ID] = struct{}{}
	r.inserts = append(r.inserts, row)
	return true, nil
}

func (r *fakeRepo) Inserts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inserts)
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

func (e *fakeEmitter) Count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.events)
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	failures  int
}

func (s *recordingState) RecordSuccess(_ context.Context, _ string, _ int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *recordingState) Successes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes
}

func (s *recordingState) RecordError(_ context.Context, _, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
}

func TestCollector_NoBaselineNoSpike(t *testing.T) {
	now := time.Now().UTC()
	buckets := []gdelt.ThemeBucket{
		{Theme: "X", Time: now, Count: 5000},
	}
	ftch := &fakeFetcher{buckets: map[string][]gdelt.ThemeBucket{"X": buckets}}
	repo := &fakeRepo{}
	emt := &fakeEmitter{}
	st := &recordingState{}

	c := gdelt.NewCollector(gdelt.CollectorConfig{
		Interval:    20 * time.Millisecond,
		Themes:      []string{"X"},
		BaselineCap: 8,
		Fetcher:     ftch,
		Repo:        repo,
		Emitter:     emt,
		State:       st,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.Equal(
		t,
		0,
		repo.Inserts(),
		"first observation has no baseline → cannot detect spike",
	)
	require.Equal(t, 0, emt.Count())
	require.Positive(t, st.successes)
}

func stableThenSpike() map[string][]gdelt.ThemeBucket {
	base := time.Now().UTC().Truncate(15 * time.Minute)
	stable := make([]gdelt.ThemeBucket, 0, 10)
	for i := 0; i < 10; i++ {
		stable = append(stable, gdelt.ThemeBucket{
			Theme: "X",
			Time:  base.Add(time.Duration(i) * 15 * time.Minute),
			Count: 100 + i,
		})
	}
	spikeBucket := gdelt.ThemeBucket{
		Theme: "X",
		Time:  base.Add(15 * 15 * time.Minute),
		Count: 5000,
	}
	return map[string][]gdelt.ThemeBucket{"X": append(stable, spikeBucket)}
}

func TestCollector_StableBaselinePlusSpikeEmitsOnce(t *testing.T) {
	ftch := &fakeFetcher{buckets: stableThenSpike()}
	repo := &fakeRepo{}
	emt := &fakeEmitter{}
	st := &recordingState{}

	c := gdelt.NewCollector(gdelt.CollectorConfig{
		Interval:    20 * time.Millisecond,
		Themes:      []string{"X"},
		BaselineCap: 8,
		Fetcher:     ftch,
		Repo:        repo,
		Emitter:     emt,
		State:       st,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		80*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.GreaterOrEqual(t, repo.Inserts(), 1, "spike must be inserted")
	require.GreaterOrEqual(t, emt.Count(), 1)
	for _, ev := range emt.events {
		require.Equal(t, events.TopicGDELTSpike, ev.Topic)
	}
}

func timelineServer(t *testing.T, articles []int) *httptest.Server {
	t.Helper()
	const all = 25_000
	start := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data := make([]map[string]any, 0, len(articles))
			for i, n := range articles {
				value := 100 * float64(n) / all
				if r.URL.Query().Get("mode") == "timelinevolraw" {
					value = float64(n)
				}
				at := start.Add(time.Duration(i) * 15 * time.Minute)
				data = append(data, map[string]any{
					"date": at.Format("20060102T150405Z"), "value": value,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"timeline": []map[string]any{{"data": data}},
			})
		}),
	)
	t.Cleanup(srv.Close)
	return srv
}

func TestCollector_TellsASpikeFromAnOrdinaryDay(t *testing.T) {
	const quarters = 24 * 4
	quietNight := make([]int, quarters)
	for i := range quietNight {
		quietNight[i] = 100 + i%3
		if i >= quarters/3 {
			quietNight[i] = min(100+10*(i-quarters/3), 250) + i%7
		}
	}
	sudden := slices.Clone(quietNight)
	sudden[quarters-1] *= 10

	for name, tc := range map[string]struct {
		articles []int
		spikes   int
	}{
		"ordinary day": {quietNight, 0},
		"tenfold rise": {sudden, 1},
	} {
		t.Run(name, func(t *testing.T) {
			repo, emt := &fakeRepo{}, &fakeEmitter{}
			state := &recordingState{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := make(chan error, 1)
			go func() {
				stopped <- gdelt.NewCollector(gdelt.CollectorConfig{
					Interval: time.Hour,
					Themes:   []string{"TERROR"},
					Fetcher: gdelt.NewClient(gdelt.ClientConfig{
						BaseURL: timelineServer(t, tc.articles).URL,
					}),
					Repo:    repo,
					Emitter: emt,
					State:   state,
				}).Run(ctx)
			}()
			require.Eventually(t, func() bool { return state.Successes() == 1 },
				10*time.Second, 5*time.Millisecond)
			cancel()
			require.ErrorIs(t, <-stopped, context.Canceled)

			require.Equal(t, tc.spikes, repo.Inserts())
			require.Equal(t, tc.spikes, emt.Count())
		})
	}
}

func TestCollector_FetchErrorsRecordsState(t *testing.T) {
	ftch := &fakeFetcher{err: errors.New("upstream 503")}
	repo := &fakeRepo{}
	emt := &fakeEmitter{}
	st := &recordingState{}

	c := gdelt.NewCollector(gdelt.CollectorConfig{
		Interval:    20 * time.Millisecond,
		Themes:      []string{"X"},
		BaselineCap: 8,
		Fetcher:     ftch,
		Repo:        repo,
		Emitter:     emt,
		State:       st,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.Equal(t, 0, repo.Inserts())
	require.Positive(t, st.failures)
}

func TestCollector_StoreErrorRecordsState(t *testing.T) {
	emt, st := &fakeEmitter{}, &recordingState{}
	onePoll, cancel := context.WithCancel(context.Background())
	cancel()

	err := gdelt.NewCollector(gdelt.CollectorConfig{
		Themes:      []string{"X"},
		BaselineCap: 8,
		Fetcher:     &fakeFetcher{buckets: stableThenSpike()},
		Repo:        &fakeRepo{err: errors.New("refused by the database")},
		Emitter:     emt,
		State:       st,
	}).Run(onePoll)

	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, emt.Count())
	require.Zero(t, st.successes)
	require.Equal(t, 1, st.failures)
}
