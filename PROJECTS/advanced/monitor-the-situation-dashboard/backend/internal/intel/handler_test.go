/*
©AngelaMos | 2026
handler_test.go

Tests for the lists in the panels, most of them with a Postgres in a container

Tests:
  A list has 50 rows, or as many as a request asks for, but never more than 500
  A shared cache may reuse any list, a browser may not
  A database that fails is a 500 for every list, which no cache may keep
  A CVE says whether it is in the KEV catalog
  Every stored CVE counts in the hour in which it was published
  Every list has the newest first, up to the limit
  A victim has only the four fields that the page shows, and 100 are the most

Connects to:
  handler.go - the code under test
  repo.go - that of every feed with a list is used
  testdb.go - starts Postgres
*/

package intel_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/intel"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func get(
	t *testing.T,
	h *intel.Handler,
	path string,
	data any,
) {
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
}

type outages struct {
	limit int
}

func (o *outages) Recent(
	_ context.Context,
	limit int,
) ([]json.RawMessage, error) {
	o.limit = limit
	return nil, nil
}

func TestHandler_NobodyGetsMoreThan500Rows(t *testing.T) {
	for query, limit := range map[string]int{
		"": 50, "?limit=": 50, "?limit=all": 50, "?limit=0": 50, "?limit=-1": 50,
		"?limit=1": 1, "?limit=500": 500, "?limit=501": 500,
		"?limit=1000000000": 500,
	} {
		list := &outages{}
		get(t, intel.NewHandler(intel.HandlerConfig{Outages: list}),
			"/intel/outages"+query, nil)
		require.Equal(t, limit, list.limit, query)
	}
}

func everyListOf(
	t *testing.T,
	db *sqlx.DB,
) map[string]*httptest.ResponseRecorder {
	t.Helper()
	r := chi.NewRouter()
	intel.NewHandler(intel.HandlerConfig{
		CVE:        cve.NewRepo(db),
		KEV:        kev.NewRepo(db),
		CFRadar:    cfradar.NewRepo(db),
		Outages:    outage.NewRepo(db, cfradar.Name),
		Ransomware: ransomware.NewRepo(db),
		USGS:       usgs.NewRepo(db),
		News:       wikipedia.NewRepo(db),
	}).RegisterRoutes(r)
	lists := map[string]*httptest.ResponseRecorder{}
	require.NoError(t, chi.Walk(r, func(
		method, route string,
		_ http.Handler,
		_ ...func(http.Handler) http.Handler,
	) error {
		lists[route] = httptest.NewRecorder()
		r.ServeHTTP(lists[route], httptest.NewRequest(method, route, nil))
		return nil
	}))
	require.Len(t, lists, 8)
	return lists
}

func TestHandler_NoCacheKeepsAFailure(t *testing.T) {
	gone, err := sqlx.Open("pgx", "")
	require.NoError(t, err)
	require.NoError(t, gone.Close())
	for route, list := range everyListOf(t, gone) {
		require.Equal(t, http.StatusInternalServerError, list.Code, route)
		require.NotContains(t, list.Header(), "Cache-Control", route)
		require.NotContains(t, list.Body.String(), "closed", route)
	}
}

func TestHandler_OnlySharedCachesMayReuseAList(t *testing.T) {
	for route, list := range everyListOf(t, testdb.New(t)) {
		require.Equal(t, http.StatusOK, list.Code, route)
		require.Equal(t, "public, max-age=0, s-maxage=30",
			list.Header().Get("Cache-Control"), route)
		require.Contains(t, list.Body.String(), `"data":`, route)
		require.NotContains(t, list.Body.String(), "null", route)
	}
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

func TestHandler_ListsTheNewestRowsFirstUpToTheLimit(t *testing.T) {
	db := testdb.New(t)
	cves, entries := cve.NewRepo(db), kev.NewRepo(db)
	hijacks, quakes := cfradar.NewRepo(db), usgs.NewRepo(db)
	for age := 2; age >= 0; age-- {
		id, at := strconv.Itoa(age), time.Now().AddDate(0, 0, -age)
		payload := json.RawMessage(`{"id":"` + id + `"}`)
		_, _, err := cves.Upsert(t.Context(), cve.Row{
			CveID: id, Published: at, LastModified: at, Payload: payload,
		})
		require.NoError(t, err)
		_, err = entries.Store(t.Context(), []kev.Row{{
			CveID: id, DateAdded: at, Payload: payload,
		}})
		require.NoError(t, err)
		require.NoError(t, hijacks.UpsertHijack(t.Context(),
			cfradar.HijackRow{
				ID: int64(age), DetectedAt: at, StartedAt: at, Payload: payload,
			}))
		_, err = quakes.Upsert(t.Context(), usgs.Row{
			ID: id, OccurredAt: at, Payload: payload,
		})
		require.NoError(t, err)
	}

	h := intel.NewHandler(intel.HandlerConfig{
		CVE: cves, KEV: entries, CFRadar: hijacks, USGS: quakes,
	})
	for path, name := range map[string]string{
		"/intel/cves": "CveID", "/intel/kev": "cveID",
		"/intel/hijacks": "id", "/intel/quakes": "id",
	} {
		var listed []map[string]any
		get(t, h, path+"?limit=2", &listed)
		require.Len(t, listed, 2, path)
		require.Equal(t, "0", listed[0][name], path)
		require.Equal(t, "1", listed[1][name], path)
	}
}

func TestHandler_ListsTheNewestOutagesFirst(t *testing.T) {
	repo := outage.NewRepo(testdb.New(t), "ioda")
	now := time.Now().UTC().Truncate(time.Second)
	outages := []outage.Outage{}
	for i := range 3 {
		o := outage.Outage{
			ID:              fmt.Sprintf("ioda-PY-%d", i),
			StartDate:       now.Add(-time.Duration(i) * time.Hour),
			Locations:       []string{"PY"},
			ASNs:            []int64{},
			NetworksDownPct: 82,
		}
		require.NoError(t, repo.Upsert(t.Context(), o))
		outages = append(outages, o)
	}

	var listed []outage.Outage
	get(t, intel.NewHandler(intel.HandlerConfig{Outages: repo}),
		"/intel/outages?limit=2", &listed)
	require.Equal(t, outages[:2], listed)
}

func TestHandler_SendsOnlyWhatThePageShowsOfAVictim(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`
		INSERT INTO ransomware_victims
			(id, post_title, group_name, discovered_at, country, sector, payload)
		SELECT n, 'victim ' || n, 'qilin',
		       timestamptz '2026-12-26 12:00Z' - make_interval(hours => n),
		       'US', 'Healthcare',
		       '{"post_title": "x", "website": "https://example.com",
		         "activity": "Healthcare", "description": "stolen files"}'
		  FROM generate_series(1, 120) n`)
	require.NoError(t, err)

	var victims []map[string]string
	get(t, intel.NewHandler(intel.HandlerConfig{
		Ransomware: ransomware.NewRepo(db),
	}), "/intel/ransomware?limit=500", &victims)
	require.Len(t, victims, 100)
	for i, victim := range victims {
		discovered := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).
			Add(-time.Duration(i+1) * time.Hour)
		require.Equal(t, map[string]string{
			"post_title": fmt.Sprintf("victim %d", i+1),
			"group_name": "qilin",
			"discovered": discovered.Format(time.RFC3339),
			"country":    "US",
		}, victim)
	}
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
	require.Len(t, news, 2)
	require.NotEqual(t, news[0].ID, news[1].ID)
	for i := range news {
		require.NotEmpty(t, news[i].ID)
		news[i].ID = ""
		news[i].OccurredAt = news[i].OccurredAt.UTC()
	}
	require.Equal(t, headlines[:2], news)
}
