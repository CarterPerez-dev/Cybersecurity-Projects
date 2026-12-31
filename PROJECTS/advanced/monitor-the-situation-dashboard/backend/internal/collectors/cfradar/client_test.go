/*
©AngelaMos | 2026
client_test.go

Tests for the Radar client, against a local server in place of Cloudflare

newRadarServer checks the parameters of each request and answers with the files
in testdata. Other tests rename a field in those files, or empty it.

Tests:
  The token is sent, and the fields get the names of the dashboard
  An answer without success, or with a time in another format, is an error
  So is an answer in which every entry lacks the same field of the page
  A single entry without its ID or its hijacker is left out
  No events, no end and no list of ASNs are nothing unusual

Connects to:
  client.go - the code under test
  collector_test.go - uses newRadarServer() as well
*/

package cfradar_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

	outages, err := c.FetchOutages(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, hits.Load())
	require.Len(t, outages, 2)
	requireJSON(t, `{
		"id": "550",
		"startDate": "2026-04-30T14:00:00Z",
		"endDate": "2026-04-30T15:30:00Z",
		"locations": ["DE"],
		"asns": [3320],
		"reason": "CABLE_CUT",
		"outageType": "REGIONAL"
	}`, outages[0])
	requireJSON(t, `{
		"id": "551",
		"startDate": "2026-05-01T09:15:00Z",
		"endDate": null,
		"locations": ["IR"],
		"asns": [],
		"reason": "",
		"outageType": ""
	}`, outages[1])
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

func answering(t *testing.T, answer string) *cfradar.Client {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(answer))
		}),
	)
	t.Cleanup(srv.Close)
	return cfradar.NewClient(cfradar.ClientConfig{BaseURL: srv.URL})
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return string(body)
}

func TestClient_FetchHijacksFailsOnAnUnknownTimeFormat(t *testing.T) {
	_, err := answering(t, `{"success":true,"result":{"events":[
		{"id":1,"min_hijack_ts":"yesterday"}]}}`).FetchHijacks(t.Context(), 7)
	require.ErrorContains(t, err, "yesterday")
}

func TestClient_FetchOutagesFailsOnSuccessFalse(t *testing.T) {
	_, err := answering(t,
		`{"success":false,"errors":[{"message":"unauthorized"}]}`).
		FetchOutages(t.Context())
	require.ErrorContains(t, err, "unauthorized")
}

func TestClient_AnAnswerWithoutAFieldOfThePageIsAnError(t *testing.T) {
	for _, field := range []string{
		"annotations", "id", "startDate", "endDate", "locations", "outage",
		"outageCause",
	} {
		_, err := answering(t, strings.ReplaceAll(
			fixture(t, "outages.json"), `"`+field+`"`, `"renamed"`)).
			FetchOutages(t.Context())
		require.ErrorContains(t, err, "fetch outages: ", field)
	}
	for _, field := range []string{
		"events", "id", "min_hijack_ts", "confidence_score", "hijacker_asn",
		"prefixes",
	} {
		_, err := answering(t, strings.ReplaceAll(
			fixture(t, "hijacks.json"), `"`+field+`"`, `"renamed"`)).
			FetchHijacks(t.Context(), 7)
		require.ErrorContains(t, err, "fetch hijacks: ", field)
	}
}

func TestClient_AnOutageWithoutASNsHasAnEmptyListOfThem(t *testing.T) {
	outages, err := answering(t, strings.ReplaceAll(
		fixture(t, "outages.json"), `"asns"`, `"renamed"`)).
		FetchOutages(t.Context())
	require.NoError(t, err)
	require.Len(t, outages, 2)
	for _, o := range outages {
		require.Equal(t, []int64{}, o.ASNs)
	}
}

func TestClient_AllOutagesCanStillGoOn(t *testing.T) {
	outages, err := answering(t, strings.Replace(
		fixture(t, "outages.json"), `"2026-04-30T15:30:00Z"`, "null", 1)).
		FetchOutages(t.Context())
	require.NoError(t, err)
	require.Len(t, outages, 2)
	require.Nil(t, outages[0].EndDate)
	require.Nil(t, outages[1].EndDate)
}

func TestClient_AQuietDayHasNoEvents(t *testing.T) {
	outages, err := answering(t,
		`{"success":true,"result":{"annotations":[]}}`).
		FetchOutages(t.Context())
	require.NoError(t, err)
	require.Empty(t, outages)
	hijacks, err := answering(t, `{"success":true,"result":{"events":[]}}`).
		FetchHijacks(t.Context(), 7)
	require.NoError(t, err)
	require.Empty(t, hijacks.Events)
}

func TestClient_LeavesOutIncompleteEntries(t *testing.T) {
	outages, err := answering(t, strings.Replace(
		fixture(t, "outages.json"), `"id": "551"`, `"id": ""`, 1)).
		FetchOutages(t.Context())
	require.NoError(t, err)
	require.Len(t, outages, 1)
	require.Equal(t, "550", outages[0].ID)

	hijacks, err := answering(t, strings.Replace(
		fixture(t, "hijacks.json"),
		`"hijacker_asn": 64500`, `"hijacker_asn": 0`, 1)).
		FetchHijacks(t.Context(), 7)
	require.NoError(t, err)
	require.Len(t, hijacks.Events, 1)
	require.EqualValues(t, 7700002, hijacks.Events[0].ID)
}
