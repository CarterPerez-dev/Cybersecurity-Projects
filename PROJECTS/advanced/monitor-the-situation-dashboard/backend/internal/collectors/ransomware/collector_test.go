// ©AngelaMos | 2026
// collector_test.go

package ransomware_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type stubFetcher struct {
	mu    sync.Mutex
	lists [][]ransomware.Victim
	polls int
}

func (s *stubFetcher) FetchRecent(
	context.Context,
) ([]ransomware.Victim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := min(s.polls, len(s.lists)-1)
	s.polls++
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

func (e *stubEmitter) Titles(t *testing.T) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	titles := []string{}
	for _, ev := range e.events {
		require.Equal(t, events.TopicRansomwareVictim, ev.Topic)
		require.Equal(t, ransomware.Name, ev.Source)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var victim ransomware.Victim
		require.NoError(t, json.Unmarshal(raw, &victim))
		titles = append(titles, victim.PostTitle)
	}
	return titles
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

func runUntil(
	t *testing.T,
	cfg ransomware.CollectorConfig,
	done func() bool,
) {
	t.Helper()
	cfg.Interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- ransomware.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_AnnouncesAVictimOnceAndStoresChanges(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	acme := ransomware.Victim{
		PostTitle: "Acme", GroupName: "lockbit", Discovered: now,
	}
	located := acme
	located.Country, located.Activity = "US", "Healthcare"
	banco := ransomware.Victim{
		PostTitle: "Banco", GroupName: "play", Discovered: now.Add(time.Hour),
	}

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
	require.Len(t, stored, 2)
	require.Equal(t, "Banco", stored[0].PostTitle)
	require.Equal(t, "US", stored[1].Country)
	require.Equal(t, "Healthcare", stored[1].Sector)
	require.Contains(t, string(stored[1].Payload), `"US"`)
}

func TestCollector_StoreErrorRecordsState(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`ALTER TABLE ransomware_victims ADD CHECK (false)`)
	require.NoError(t, err)
	fetcher := &stubFetcher{lists: [][]ransomware.Victim{
		{{PostTitle: "Acme", GroupName: "lockbit"}},
	}}
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, ransomware.CollectorConfig{
		Fetcher: fetcher,
		Repo:    ransomware.NewRepo(db),
		Emitter: emitter,
		State:   state,
	}, func() bool { return fetcher.Polls() > 1 })

	require.Zero(t, state.successes)
	require.NotEmpty(t, state.failures)
	require.Empty(t, emitter.Titles(t))
}
