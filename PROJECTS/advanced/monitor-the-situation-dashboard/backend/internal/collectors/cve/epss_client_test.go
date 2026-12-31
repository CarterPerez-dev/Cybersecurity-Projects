/*
©AngelaMos | 2026
epss_client_test.go

Tests for the EPSS client, against a local server in place of FIRST

Tests:
  The scores of a recorded answer are read, unless they are too old
  250 CVEs take three requests, and an empty list takes none
  Scores that cannot be read are left out, and the others are returned
  If no score can be read, the lookup stops with an error
  An answer in another format is an error

Connects to:
  epss_client.go - the code under test
*/

package cve_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
)

func daysAgo(days int) string {
	return time.Now().UTC().AddDate(0, 0, -days).Format(time.DateOnly)
}

func recordedScores(t *testing.T, day string) string {
	t.Helper()
	const recordedDay = "2026-12-26"
	answer, err := os.ReadFile("testdata/epss_batch.json")
	require.NoError(t, err)
	require.Contains(t, string(answer), recordedDay)
	return strings.ReplaceAll(string(answer), recordedDay, day)
}

func lookUp(t *testing.T, answer string) (map[string]cve.EPSSScore, error) {
	t.Helper()
	ids := []string{"CVE-2024-3094", "CVE-2024-21413"}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, strings.Join(ids, ","), r.URL.Query().Get("cve"))
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	return cve.NewEPSSClient(cve.EPSSClientConfig{BaseURL: srv.URL}).
		LookupBatch(t.Context(), ids)
}

func TestEPSSClient_BatchLookupDecodesScores(t *testing.T) {
	scores, err := lookUp(t, recordedScores(t, daysAgo(1)))
	require.NoError(t, err)
	require.Len(t, scores, 2)

	got := scores["CVE-2024-3094"]
	require.InDelta(t, 0.909, got.Score, 0.0001)
	require.InDelta(t, 0.99809, got.Percentile, 0.0001)
}

func TestEPSSClient_ScoresThatAreNoLongerUpdatedAreAnError(t *testing.T) {
	_, err := lookUp(t, recordedScores(t, daysAgo(2)))
	require.NoError(t, err)

	old := daysAgo(5)
	_, err = lookUp(t, recordedScores(t, old))
	require.ErrorContains(t, err, "no score in 2 rows: ")
	require.ErrorContains(t, err, old)
}

func TestEPSSClient_ChunksOver100PerRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(`{"status":"OK","data":[]}`))
		}),
	)
	defer srv.Close()

	c := cve.NewEPSSClient(cve.EPSSClientConfig{BaseURL: srv.URL})

	ids := make([]string, 250)
	for i := range ids {
		ids[i] = "CVE-2024-X"
	}
	_, err := c.LookupBatch(context.Background(), ids)
	require.NoError(t, err)
	require.EqualValues(t, 3, hits.Load())
}

func first(
	t *testing.T,
	percentiles map[string]string,
) (client *cve.EPSSClient, requests *atomic.Int32) {
	t.Helper()
	requests = &atomic.Int32{}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			data := []map[string]string{}
			for _, id := range strings.Split(r.URL.Query().Get("cve"), ",") {
				percentile, isGiven := percentiles[id]
				if !isGiven {
					percentile = "0.500000000"
				}
				data = append(data, map[string]string{
					"cve": id, "epss": "0.012340000", "percentile": percentile,
					"date": daysAgo(1),
				})
			}
			_ = json.NewEncoder(w).Encode(
				map[string]any{"status": "OK", "data": data})
		}),
	)
	t.Cleanup(srv.Close)
	return cve.NewEPSSClient(cve.EPSSClientConfig{BaseURL: srv.URL}), requests
}

func cveIDs(count int) []string {
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%04d", i)
	}
	return ids
}

func TestEPSSClient_LeavesOutOnlyTheScoresItCannotRead(t *testing.T) {
	unreadable := map[string]string{
		"CVE-2026-0001": "",
		"CVE-2026-0002": "high",
		"CVE-2026-0003": "NaN",
		"CVE-2026-0004": "97.5",
		"CVE-2026-0005": "-0.1",
		"CVE-2026-0100": "",
	}
	client, requests := first(t, unreadable)
	scores, err := client.LookupBatch(t.Context(), cveIDs(101))
	require.NoError(t, err)
	require.EqualValues(t, 2, requests.Load())
	require.Len(t, scores, 101-len(unreadable))
	for id := range unreadable {
		require.NotContains(t, scores, id)
	}
	require.InDelta(t, 0.5, scores["CVE-2026-0099"].Percentile, 0.0001)
}

func TestEPSSClient_StopsWhenItCanReadNoScoreAtAll(t *testing.T) {
	unreadable := map[string]string{}
	for _, id := range cveIDs(250) {
		unreadable[id] = "97.5%"
	}
	client, requests := first(t, unreadable)
	_, err := client.LookupBatch(t.Context(), cveIDs(250))
	require.ErrorContains(t, err, "no score in 100 rows")
	require.EqualValues(t, 1, requests.Load())
}

func TestEPSSClient_AnAnswerItCannotReadIsAnError(t *testing.T) {
	answers := []string{
		`{}`,
		`{"status":"OK","scores":[]}`,
		`{"status":"Not Found","status-code":404,"data":[]}`,
		recordedScores(t, "yesterday"),
	}
	for _, field := range []string{
		"status", "data", "cve", "epss", "percentile", "date",
	} {
		answers = append(answers, strings.ReplaceAll(
			recordedScores(t, daysAgo(1)), `"`+field+`":`, `"renamed":`))
	}
	for _, answer := range answers {
		_, err := lookUp(t, answer)
		require.Error(t, err, answer)
	}
}

func TestEPSSClient_EmptyInputReturnsEmptyMap(t *testing.T) {
	c := cve.NewEPSSClient(cve.EPSSClientConfig{BaseURL: "http://invalid"})
	out, err := c.LookupBatch(context.Background(), nil)
	require.NoError(t, err)
	require.Empty(t, out)
}
