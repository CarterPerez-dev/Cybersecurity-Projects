// ©AngelaMos | 2026
// collector_test.go

package kev_test

import (
	"context"
	"encoding/json"
	"os"
	"sync"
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

type noopState struct{}

func (noopState) RecordSuccess(context.Context, string, int64) {}
func (noopState) RecordError(context.Context, string, string)  {}

func TestCollector_AnnouncesAdditionsAndStoresChanges(t *testing.T) {
	raw, err := os.ReadFile("testdata/kev_catalog.json")
	require.NoError(t, err)
	var first kev.Catalog
	require.NoError(t, json.Unmarshal(raw, &first))
	require.Greater(t, len(first.Vulnerabilities), 1)
	require.Equal(t,
		"Unknown", first.Vulnerabilities[0].KnownRansomwareCampaignUse)

	second := first
	second.Vulnerabilities = append([]kev.Vulnerability{{
		CveID: "CVE-2026-99999", DateAdded: "2026-05-02",
	}}, first.Vulnerabilities...)
	second.Vulnerabilities[1].KnownRansomwareCampaignUse = "Known"

	repo := kev.NewRepo(testdb.New(t))
	fetcher := &stubFetcher{catalogs: []kev.Catalog{first, second}}
	emitter := &stubEmitter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- kev.NewCollector(kev.CollectorConfig{
			Interval: 10 * time.Millisecond,
			Fetcher:  fetcher,
			Repo:     repo,
			Emitter:  emitter,
			State:    noopState{},
		}).Run(ctx)
	}()
	require.Eventually(t, func() bool { return fetcher.Polls() > 3 },
		10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)

	require.Equal(t, []string{"CVE-2026-99999"}, emitter.IDs(t))
	stored, err := repo.RecentByDateAdded(context.Background(), 100)
	require.NoError(t, err)
	require.Len(t, stored, len(second.Vulnerabilities))
	require.Equal(t, "CVE-2026-99999", stored[0].CveID)
	require.Equal(t, first.Vulnerabilities[0].CveID, stored[1].CveID)
	require.Equal(t, "Known", stored[1].RansomwareUse)
	require.Contains(t, string(stored[1].Payload), `"Known"`)
}
