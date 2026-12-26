// ©AngelaMos | 2026
// client_test.go

package cfradar_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
)

const (
	outagesPath = "/client/v4/radar/annotations/outages"
	hijacksPath = "/client/v4/radar/bgp/hijacks/events"
)

func newRadarServer(t *testing.T, authHits *atomic.Int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	serve := func(path, fixture string, query map[string]string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer test-token" {
				authHits.Add(1)
			}
			for name, want := range query {
				require.Equal(t, want, r.URL.Query().Get(name), name)
			}
			body, err := os.ReadFile(fixture)
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		})
	}
	serve(outagesPath, "testdata/outages.json", map[string]string{
		"dateRange": "4w", "limit": "100",
	})
	serve(hijacksPath, "testdata/hijacks.json", map[string]string{
		"dateRange": "1d", "minConfidence": "7", "per_page": "100",
		"sortBy": "TIME", "sortOrder": "DESC",
	})
	return httptest.NewServer(mux)
}

func requireJSON(t *testing.T, want string, got any) {
	t.Helper()
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, want, string(raw))
}

func TestClient_FetchOutagesSendsBearerAndDecodes(t *testing.T) {
	var hits atomic.Int32
	srv := newRadarServer(t, &hits)
	defer srv.Close()

	c := cfradar.NewClient(cfradar.ClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "test-token",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	body, err := c.FetchOutages(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, hits.Load())
	require.Len(t, body.Annotations, 2)
	requireJSON(t, `{
		"id": "550",
		"startDate": "2026-04-30T14:00:00Z",
		"endDate": "2026-04-30T15:30:00Z",
		"locations": ["DE"],
		"asns": [3320],
		"reason": "CABLE_CUT",
		"outageType": "REGIONAL"
	}`, body.Annotations[0])
	requireJSON(t, `{
		"id": "551",
		"startDate": "2026-05-01T09:15:00Z",
		"endDate": null,
		"locations": ["IR"],
		"asns": [],
		"reason": "",
		"outageType": ""
	}`, body.Annotations[1])
}

func TestClient_FetchHijacksDecodes(t *testing.T) {
	var hits atomic.Int32
	srv := newRadarServer(t, &hits)
	defer srv.Close()

	c := cfradar.NewClient(cfradar.ClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "test-token",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	body, err := c.FetchHijacks(ctx, 7)
	require.NoError(t, err)
	require.Len(t, body.Events, 2)
	requireJSON(t, `{
		"id": 7700001,
		"detectedAt": "2026-05-01T17:21:50.952Z",
		"startedAt": "2026-05-01T17:21:50.952Z",
		"duration": 600,
		"confidenceScore": 10,
		"hijackerAsn": 64500,
		"hijackerCountry": "BR",
		"victimAsns": [15169, 13335],
		"prefixes": ["203.0.113.0/24"]
	}`, body.Events[0])
	requireJSON(t, `{
		"id": 7700002,
		"detectedAt": "2026-05-01T18:00:00Z",
		"startedAt": "2026-05-01T18:00:00Z",
		"duration": 0,
		"confidenceScore": 7,
		"hijackerAsn": 4200000001,
		"victimAsns": [3356],
		"prefixes": ["198.51.100.0/24", "198.51.101.0/24"]
	}`, body.Events[1])
}

func TestClient_FetchHijacksFailsOnAnUnknownTimeFormat(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"success":true,"result":{"events":[
				{"id":1,"min_hijack_ts":"yesterday"}]}}`))
		}),
	)
	defer srv.Close()

	c := cfradar.NewClient(cfradar.ClientConfig{BaseURL: srv.URL})
	_, err := c.FetchHijacks(context.Background(), 7)
	require.ErrorContains(t, err, "yesterday")
}

func TestClient_FetchOutagesFailsOnSuccessFalse(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(
				[]byte(
					`{"success":false,"errors":[{"message":"unauthorized"}]}`,
				),
			)
		}),
	)
	defer srv.Close()

	c := cfradar.NewClient(
		cfradar.ClientConfig{BaseURL: srv.URL, BearerToken: "x"},
	)
	_, err := c.FetchOutages(context.Background())
	require.Error(t, err)
}
