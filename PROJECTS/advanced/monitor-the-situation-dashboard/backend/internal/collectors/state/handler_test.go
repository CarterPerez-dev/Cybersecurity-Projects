/*
©AngelaMos | 2026
handler_test.go

Tests for the list of collector states, one of them with a Postgres in a container

Tests:
  A database that fails is a 500 without the reason, and no empty list
  Every collector that is turned on is listed with its last success, and no other
  One that has not reported yet is pending and does not count as stale
  One is stale after two intervals without a success, or if it only had errors
  The text of an error is not in the answer

Connects to:
  handler.go, repo.go - the code under test
  testdb.go - starts Postgres
*/

package state_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestHandler_ADatabaseThatFailsIsNoEmptyList(t *testing.T) {
	gone, err := sqlx.Open("pgx", "")
	require.NoError(t, err)
	require.NoError(t, gone.Close())
	r := chi.NewRouter()
	state.NewHandler(state.NewRepo(gone), nil).RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/collectors", nil))
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.NotContains(t, w.Body.String(), "closed")
}

func TestHandler_ListsTheStatusOfEveryEnabledCollector(t *testing.T) {
	db := testdb.New(t)
	repo := state.NewRepo(db)
	ctx := context.Background()

	repo.RecordSuccess(ctx, "dshield", 1)
	repo.RecordSuccess(ctx, "cve", 1)
	repo.RecordError(ctx, "cve", "token abc123 was rejected")
	repo.RecordSuccess(ctx, "usgs", 1)
	repo.RecordError(ctx, "cfradar", "upstream 401")
	repo.RecordSuccess(ctx, "disabled", 1)
	_, err := db.Exec(`
		UPDATE collector_state
		   SET last_success_at = now() - CASE name
		           WHEN 'dshield' THEN interval '119 minutes'
		           ELSE interval '3 minutes'
		       END
		 WHERE name IN ('dshield', 'usgs')`)
	require.NoError(t, err)

	r := chi.NewRouter()
	state.NewHandler(repo, map[string]time.Duration{
		"dshield": time.Hour,
		"cve":     5 * time.Minute,
		"usgs":    time.Minute,
		"cfradar": 5 * time.Minute,
		"kev":     time.Hour,
	}).RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/collectors", nil))

	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "abc123")
	var body struct {
		Data []state.Status `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))

	got := map[string]state.Status{}
	haveNeverWorked := []string{"cfradar", "kev"}
	for _, status := range body.Data {
		require.Equal(t, slices.Contains(haveNeverWorked, status.Name),
			status.LastSuccessAt == nil, status.Name)
		if status.LastSuccessAt != nil {
			require.WithinDuration(t, time.Now(), *status.LastSuccessAt,
				2*time.Hour)
			status.LastSuccessAt = nil
		}
		got[status.Name] = status
	}
	require.Equal(t, map[string]state.Status{
		"dshield": {
			Name: "dshield", State: state.StateHealthy, IntervalSeconds: 3600,
		},
		"cve": {
			Name: "cve", State: state.StateDegraded, IntervalSeconds: 300,
		},
		"usgs": {
			Name: "usgs", State: state.StateHealthy, IntervalSeconds: 60,
			Stale: true,
		},
		"cfradar": {
			Name: "cfradar", State: state.StateDegraded, IntervalSeconds: 300,
			Stale: true,
		},
		"kev": {
			Name: "kev", State: state.StatePending, IntervalSeconds: 3600,
		},
	}, got)
}
