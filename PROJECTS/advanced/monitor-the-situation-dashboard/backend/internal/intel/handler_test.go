// ©AngelaMos | 2026
// handler_test.go

package intel_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/intel"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func get(
	t *testing.T,
	h *intel.Handler,
	path string,
	data any,
) http.Header {
	t.Helper()
	r := chi.NewRouter()
	h.RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	body := struct {
		Data any `json:"data"`
	}{Data: data}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return w.Header()
}

func TestHandler_OnlySharedCachesMayReuseAList(t *testing.T) {
	var entries []any
	header := get(t, intel.NewHandler(intel.HandlerConfig{
		KEV: kev.NewRepo(testdb.New(t)),
	}), "/intel/kev", &entries)
	require.Equal(t,
		"public, max-age=0, s-maxage=30", header.Get("Cache-Control"))
}

func TestHandler_CVEsCarryTheKEVFlag(t *testing.T) {
	db := testdb.New(t)
	repo := cve.NewRepo(db)
	now := time.Now()
	for i := range 2 {
		_, _, err := repo.Upsert(context.Background(), cve.Row{
			CveID:        fmt.Sprintf("CVE-2026-000%d", i),
			Published:    now,
			LastModified: now.Add(-time.Duration(i) * time.Hour),
			Payload:      json.RawMessage(`{}`),
		})
		require.NoError(t, err)
	}
	_, err := kev.NewRepo(db).Store(context.Background(), []kev.Row{{
		CveID: "CVE-2026-0001", DateAdded: now, Payload: json.RawMessage(`{}`),
	}})
	require.NoError(t, err)

	var cves []struct {
		CveID string
		InKEV bool
	}
	get(t, intel.NewHandler(intel.HandlerConfig{CVE: repo}),
		"/intel/cves", &cves)
	require.Len(t, cves, 2)
	require.False(t, cves[0].InKEV)
	require.Equal(t, "CVE-2026-0001", cves[1].CveID)
	require.True(t, cves[1].InKEV)
}

func TestHandler_CVEVelocityCountsEveryStoredCVE(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`
		INSERT INTO cve_events (cve_id, published, last_modified, payload)
		SELECT 'CVE-2019-' || n, now() - interval '7 years', now(), '{}'::jsonb
		  FROM generate_series(1, 180) n
		UNION ALL
		SELECT 'CVE-2026-' || n, now() - interval '30 minutes',
		       now() - interval '30 minutes', '{}'::jsonb
		  FROM generate_series(1, 150) n`)
	require.NoError(t, err)

	var velocity struct {
		Hourly []int `json:"hourly"`
	}
	get(t, intel.NewHandler(intel.HandlerConfig{CVE: cve.NewRepo(db)}),
		"/intel/cves/velocity", &velocity)
	require.Len(t, velocity.Hourly, 24)
	require.Equal(t, 150, velocity.Hourly[23])
}

func TestHandler_NewsListsTheNewestHeadlinesFirst(t *testing.T) {
	db := testdb.New(t)
	repo := wikipedia.NewRepo(db)
	now := time.Now().UTC().Truncate(time.Millisecond)
	headlines := []wikipedia.Headline{}
	for i := range 3 {
		headlines = append(headlines, wikipedia.Headline{
			Slug:       fmt.Sprintf("Article_%d", i),
			Text:       fmt.Sprintf("Headline %d", i),
			OccurredAt: now.Add(-time.Duration(i) * time.Hour),
		})
	}
	_, err := repo.StoreRevision(context.Background(), 1, headlines)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO world_events (id, source, occurred_at, headline, payload)
		VALUES ('g', 'gdelt_spike', now(), 'not a headline', '{}')`)
	require.NoError(t, err)

	var news []wikipedia.Headline
	get(t, intel.NewHandler(intel.HandlerConfig{News: repo}),
		"/intel/news?limit=2", &news)
	for i := range news {
		news[i].OccurredAt = news[i].OccurredAt.UTC()
	}
	require.Equal(t, headlines[:2], news)
}
