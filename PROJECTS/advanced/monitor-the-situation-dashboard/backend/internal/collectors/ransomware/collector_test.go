/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the feed to rows, events and requests

The rows are in a Postgres in a container, and the test for restarts has a Redis
as well. TestMain sets another time zone than UTC, so a time that the code does
not convert is noticed.

Tests:
  A victim is announced once, and a country that is added later is stored
  The newest victim is announced last
  An event has the same text as the stored victim
  A poll fails if the feed fails or stands still, or if a victim is not stored,
    which holds up no other
  There is one poll every 30 minutes, also if the feed or Redis fails
  After a restart the feed is not asked again, whatever the answer was

Connects to:
  collector.go, repo.go - the code under test
  client_test.go - has feed(), entry() and victimPage()
  slot.go - reserves the requests in the test for restarts
  testdb.go - starts Postgres and Redis
*/

package ransomware_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestMain(m *testing.M) {
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	os.Exit(m.Run())
}

type stubFetcher struct {
	mu    sync.Mutex
	lists [][]ransomware.Victim
	err   error
	polls int
}

func (s *stubFetcher) FetchRecent(
	context.Context,
) ([]ransomware.Victim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := min(s.polls, len(s.lists)-1)
	s.polls++
	if s.err != nil {
		return nil, s.err
	}
	return s.lists[current], nil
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

func (e *stubEmitter) Payloads(t *testing.T) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	payloads := []string{}
	for _, ev := range e.events {
		require.Equal(t, events.TopicRansomwareVictim, ev.Topic)
		require.Equal(t, ransomware.Name, ev.Source)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		payloads = append(payloads, string(raw))
	}
	return payloads
}

func (e *stubEmitter) Titles(t *testing.T) []string {
	t.Helper()
	titles := []string{}
	for _, payload := range e.Payloads(t) {
		var victim ransomware.Victim
		require.NoError(t, json.Unmarshal([]byte(payload), &victim))
		titles = append(titles, victim.PostTitle)
	}
	return titles
}

type stubSlot struct {
	reservedUntil time.Time
	err           error
}

func (s *stubSlot) Reserve(
	_ context.Context,
	interval time.Duration,
) (time.Duration, error) {
	if s.err != nil {
		return 0, s.err
	}
	if wait := time.Until(s.reservedUntil); wait > 0 {
		return wait, nil
	}
	s.reservedUntil = time.Now().Add(interval)
	return 0, nil
}

type stubState struct {
	mu        sync.Mutex
	successes int
	failures  []string
}

func (s *stubState) RecordSuccess(context.Context, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *stubState) RecordError(ctx context.Context, _, msg string) {
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, msg)
}

func (s *stubState) HasPolled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes+len(s.failures) > 0
}

type emptyRepo struct{}

func (emptyRepo) Upsert(context.Context, ransomware.Victim) error {
	return nil
}

func (emptyRepo) KnownIDs(
	context.Context,
	[]string,
) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func victim(title string, discovered time.Time) ransomware.Victim {
	return ransomware.Victim{
		PostTitle: title, GroupName: "lockbit", Discovered: discovered,
	}
}

func runUntil(
	t *testing.T,
	cfg ransomware.CollectorConfig,
	done func() bool,
) {
	t.Helper()
	if cfg.Slot == nil {
		cfg.Interval, cfg.Slot = 5*time.Millisecond, &stubSlot{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- ransomware.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_AnnouncesAVictimOnceAndStoresItsCountry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	acme := victim("Acme", now.Add(-2*time.Hour))
	located := acme
	located.Country = "US"
	banco := victim("Banco", now.Add(-time.Hour))

	repo := ransomware.NewRepo(testdb.New(t))
	fetcher := &stubFetcher{lists: [][]ransomware.Victim{
		{acme}, {banco, located},
	}}
	emitter, state := &stubEmitter{}, &stubState{}
	runUntil(t, ransomware.CollectorConfig{
		Fetcher: fetcher, Repo: repo, Emitter: emitter, State: state,
	}, func() bool { return fetcher.Polls() > 3 })

	require.Positive(t, state.successes)
	require.Equal(t, []string{"Acme", "Banco"}, emitter.Titles(t))
	stored, err := repo.Recent(context.Background(), 10)
	require.NoError(t, err)
	require.Equal(t, []ransomware.Victim{banco, located}, stored)
}

func TestCollector_EmitsTheNewestVictimLast(t *testing.T) {
	now := time.Now().UTC()
	newest, older := victim("Newest", now), victim("Older", now.Add(-time.Hour))
	fetcher := &stubFetcher{lists: [][]ransomware.Victim{
		{newest, older, newest},
	}}
	emitter := &stubEmitter{}
	runUntil(t, ransomware.CollectorConfig{
		Fetcher: fetcher,
		Repo:    ransomware.NewRepo(testdb.New(t)),
		Emitter: emitter,
		State:   &stubState{},
	}, func() bool { return fetcher.Polls() > 1 })
	require.Equal(t, []string{"Older", "Newest"}, emitter.Titles(t))
}

func TestCollector_AnEventReadsLikeTheStoredVictim(t *testing.T) {
	acme := victim("Acme", time.Now().UTC().Truncate(time.Second))
	acme.Country = "US"
	repo := ransomware.NewRepo(testdb.New(t))
	emitter := &stubEmitter{}
	runUntil(t, ransomware.CollectorConfig{
		Fetcher: &stubFetcher{lists: [][]ransomware.Victim{{acme}}},
		Repo:    repo,
		Emitter: emitter,
		State:   &stubState{},
	}, func() bool { return len(emitter.Payloads(t)) == 1 })

	want := `{"post_title":"Acme","group_name":"lockbit","discovered":"` +
		acme.Discovered.Format(time.RFC3339) + `","country":"US"}`
	require.Equal(t, []string{want}, emitter.Payloads(t))
	stored, err := repo.Recent(context.Background(), 1)
	require.NoError(t, err)
	body, err := json.Marshal(stored)
	require.NoError(t, err)
	require.Equal(t, "["+want+"]", string(body))
}

func TestCollector_AFailedPollRecordsState(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`
		ALTER TABLE ransomware_victims ADD CHECK (post_title <> 'Refused')`)
	require.NoError(t, err)
	now := time.Now().UTC()
	for name, tc := range map[string]struct {
		fetcher   *stubFetcher
		announced []string
	}{
		"provider fails": {
			&stubFetcher{err: errors.New("upstream 503")}, []string{},
		},
		"first victim not stored": {
			&stubFetcher{lists: [][]ransomware.Victim{{
				victim("Refused", now.Add(-time.Hour)), victim("Banco", now),
			}}},
			[]string{"Banco"},
		},
		"feed stands still": {
			&stubFetcher{lists: [][]ransomware.Victim{
				{victim("Acme", now.Add(-25*time.Hour))},
			}},
			[]string{"Acme"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			emitter, state := &stubEmitter{}, &stubState{}
			runUntil(t, ransomware.CollectorConfig{
				Fetcher: tc.fetcher,
				Repo:    ransomware.NewRepo(db),
				Emitter: emitter,
				State:   state,
			}, func() bool { return tc.fetcher.Polls() > 1 })
			require.Zero(t, state.successes)
			require.NotEmpty(t, state.failures)
			require.Equal(t, tc.announced, emitter.Titles(t))
		})
	}
}

func TestCollector_PollsEveryHalfHour(t *testing.T) {
	for name, tc := range map[string]struct {
		firstPoll time.Duration
		slotErr   error
		feedErr   error
	}{
		"feed works":               {},
		"feed fails":               {feedErr: errors.New("upstream 503")},
		"reserved by a run before": {firstPoll: 10 * time.Minute},
		"redis is down":            {slotErr: errors.New("no answer")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fetcher := &stubFetcher{
					lists: [][]ransomware.Victim{
						{victim("Acme", time.Now())},
					},
					err: tc.feedErr,
				}
				go func() {
					_ = ransomware.NewCollector(ransomware.CollectorConfig{
						Slot: &stubSlot{
							reservedUntil: time.Now().Add(tc.firstPoll),
							err:           tc.slotErr,
						},
						Fetcher: fetcher,
						Repo:    emptyRepo{},
						Emitter: &stubEmitter{},
						State:   &stubState{},
					}).Run(t.Context())
				}()

				pollsAfter := func(d time.Duration) int {
					time.Sleep(d)
					synctest.Wait()
					return fetcher.Polls()
				}
				if tc.firstPoll > 0 {
					require.Zero(t, pollsAfter(tc.firstPoll-time.Second))
				}
				require.Equal(t, 1, pollsAfter(time.Second))
				require.Equal(t, 1, pollsAfter(30*time.Minute-2*time.Second))
				require.Equal(t, 2, pollsAfter(2*time.Second))
			})
		})
	}
}

type watchedSlot struct {
	*ratelimit.Slot
	isTaken atomic.Bool
}

func (s *watchedSlot) Reserve(
	ctx context.Context,
	interval time.Duration,
) (time.Duration, error) {
	wait, err := s.Slot.Reserve(ctx, interval)
	s.isTaken.Store(wait > 0)
	return wait, err
}

func TestCollector_ARestartDoesNotAskAgain(t *testing.T) {
	const noAnswer = 0
	for name, tc := range map[string]struct {
		status    int
		victimAge time.Duration
	}{
		"after a success":                {status: http.StatusOK},
		"after a feed that stands still": {http.StatusOK, 25 * time.Hour},
		"after a refusal":                {status: http.StatusForbidden},
		"after an outage":                {status: http.StatusBadGateway},
		"during a request":               {status: noAnswer},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if tc.status == noAnswer {
						<-r.Context().Done()
						return
					}
					w.WriteHeader(tc.status)
					published := time.Now().Add(-tc.victimAge)
					_, _ = w.Write([]byte(feed(entry(victimPage("Acme@qilin"),
						published.Format(time.RFC1123Z)))))
				}),
			)
			defer srv.Close()
			rdb := testdb.Redis(t)
			for range 4 {
				before := requests.Load()
				state, slot := &stubState{}, &watchedSlot{
					Slot: ratelimit.NewSlot(rdb, ransomware.Name),
				}
				runUntil(t, ransomware.CollectorConfig{
					Slot: slot,
					Fetcher: ransomware.NewClient(
						ransomware.ClientConfig{BaseURL: srv.URL}),
					Repo:    emptyRepo{},
					Emitter: &stubEmitter{},
					State:   state,
				}, func() bool {
					return slot.isTaken.Load() || state.HasPolled() ||
						tc.status == noAnswer && requests.Load() > before
				})
			}
			require.EqualValues(t, 1, requests.Load())
		})
	}
}
