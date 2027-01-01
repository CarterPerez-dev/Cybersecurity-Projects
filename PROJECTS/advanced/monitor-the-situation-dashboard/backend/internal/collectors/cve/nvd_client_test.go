/*
©AngelaMos | 2026
nvd_client_test.go

Tests for the NVD client, against a local server in place of NVD

Several of them use an answer with five CVEs that NVD has sent. One renames
each field in it that the client needs, to see that the change is noticed.

Tests:
  The request has the API key, a start and an end
  The rating is that of CVSS 3.1, or else that of 3.0 or 4.0
  A rating can be missing or zero, but one without its score does not count
  An answer of several pages is put together
  An answer without its CVEs or without a field that is needed is an error

Connects to:
  nvd_client.go - the code under test
*/

package cve_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
)

func TestNVDClient_FetchSendsAPIKeyAndDecodes(t *testing.T) {
	var sawKey, sawStart, sawEnd string
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawKey = r.Header.Get("apiKey")
			sawStart = r.URL.Query().Get("lastModStartDate")
			sawEnd = r.URL.Query().Get("lastModEndDate")
			body, err := os.ReadFile("testdata/nvd_2h_window.json")
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}),
	)
	defer srv.Close()

	c := cve.NewNVDClient(
		cve.NVDClientConfig{BaseURL: srv.URL, APIKey: "test-key"},
	)

	end := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	start := end.Add(-2 * time.Hour)

	resp, err := c.Fetch(context.Background(), start, end)
	require.NoError(t, err)
	require.NotEmpty(t, resp.Vulnerabilities)
	require.Equal(t, "test-key", sawKey)
	require.NotEmpty(t, sawStart)
	require.NotEmpty(t, sawEnd)
}

func TestNVDClient_PrimarySeverityFromV31(t *testing.T) {
	v := cve.NVDVulnRoot{CVE: cve.NVDCVE{
		ID: "CVE-2026-X",
		Metrics: &cve.NVDMetrics{
			CVSSv31: []cve.NVDMetricEntry{
				{
					CVSSData: cve.NVDCVSSData{
						BaseScore:    9.8,
						BaseSeverity: "CRITICAL",
					},
				},
			},
		},
	}}
	score, sev := v.PrimarySeverity()
	require.InDelta(t, 9.8, score, 0.0001)
	require.Equal(t, "CRITICAL", sev)
}

func TestNVDClient_PrimarySeverityFallsBackToV30(t *testing.T) {
	v := cve.NVDVulnRoot{CVE: cve.NVDCVE{
		ID: "CVE-2018-X",
		Metrics: &cve.NVDMetrics{
			CVSSv30: []cve.NVDMetricEntry{
				{
					CVSSData: cve.NVDCVSSData{
						BaseScore:    7.5,
						BaseSeverity: "HIGH",
					},
				},
			},
		},
	}}
	score, sev := v.PrimarySeverity()
	require.InDelta(t, 7.5, score, 0.0001)
	require.Equal(t, "HIGH", sev)
}

func recorded(t *testing.T) string {
	t.Helper()
	answer, err := os.ReadFile("testdata/nvd_2h_window.json")
	require.NoError(t, err)
	return string(answer)
}

func TestNVDClient_PrimarySeverityOfEveryCVEInACapturedResponse(
	t *testing.T,
) {
	resp, err := fetchCVEs(t, recorded(t))
	require.NoError(t, err)

	ratings := map[string]string{}
	for _, v := range resp.Vulnerabilities {
		score, severity := v.PrimarySeverity()
		ratings[v.CVE.ID] = fmt.Sprintf("%.1f %s", score, severity)
	}
	require.Equal(t, map[string]string{
		"CVE-2026-138229": "6.3 MEDIUM",
		"CVE-2026-141579": "7.0 HIGH",
		"CVE-2026-142757": "5.3 MEDIUM",
		"CVE-2026-159222": "6.9 MEDIUM",
		"CVE-2026-160138": "4.3 MEDIUM",
	}, ratings)
}

func fetchCVEs(t *testing.T, answer string) (cve.NVDResponse, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	now := time.Now()
	return cve.NewNVDClient(cve.NVDClientConfig{BaseURL: srv.URL}).
		Fetch(t.Context(), now.Add(-time.Hour), now)
}

func TestNVDClient_ACVEWithoutAFieldOfThePageIsAnError(t *testing.T) {
	for _, field := range []string{
		"totalResults", "id", "published", "lastModified", "metrics",
		"cvssData", "baseScore", "baseSeverity",
	} {
		_, err := fetchCVEs(t, strings.ReplaceAll(
			recorded(t), `"`+field+`"`, `"renamed"`))
		require.ErrorContains(t, err, "nvd fetch page 0", field)
	}
}

func TestNVDClient_ARatingWithoutItsScoreIsNoRating(t *testing.T) {
	resp, err := fetchCVEs(t,
		strings.Replace(recorded(t), `"baseScore":7.0,`, "", 1))
	require.NoError(t, err)
	require.Len(t, resp.Vulnerabilities, 5)
	require.Equal(t, "CVE-2026-141579", resp.Vulnerabilities[0].CVE.ID)
	score, severity := resp.Vulnerabilities[0].PrimarySeverity()
	require.Zero(t, score)
	require.Empty(t, severity)
}

func TestNVDClient_ARatingCanBeMissingOrZero(t *testing.T) {
	const dates = `"published":"2026-12-27T01:18:00.423",
		"lastModified":"2026-12-27T01:18:00.423"`
	for _, metrics := range []string{
		`{}`,
		`{"cvssMetricV2":[{"cvssData":{"baseScore":5.0}}]}`,
		`{"cvssMetricV31":[{"cvssData":{
			"baseScore":0.0,"baseSeverity":"NONE"}}]}`,
	} {
		resp, err := fetchCVEs(t, `{"totalResults":1,"format":"NVD_CVE",
			"vulnerabilities":[{"cve":{"id":"CVE-2026-0001",`+dates+`,
			"metrics":`+metrics+`}}]}`)
		require.NoError(t, err, metrics)
		require.Len(t, resp.Vulnerabilities, 1)
	}
}

func TestNVDClient_PrimarySeverityZeroWhenMissing(t *testing.T) {
	v := cve.NVDVulnRoot{CVE: cve.NVDCVE{ID: "CVE-X"}}
	score, sev := v.PrimarySeverity()
	require.Zero(t, score)
	require.Empty(t, sev)
}

func TestNVDClient_FetchPaginatesAcrossMultiplePages(t *testing.T) {
	const total = 4500
	var hits atomic.Int32

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			startIdx, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
			perPage, _ := strconv.Atoi(r.URL.Query().Get("resultsPerPage"))
			if perPage <= 0 {
				perPage = 2000
			}
			end := startIdx + perPage
			if end > total {
				end = total
			}
			vulns := make([]cve.NVDVulnRoot, 0, end-startIdx)
			for i := startIdx; i < end; i++ {
				vulns = append(vulns, cve.NVDVulnRoot{CVE: cve.NVDCVE{
					ID:           fmt.Sprintf("CVE-2026-%05d", i),
					Published:    cve.NVDTime{Time: time.Now()},
					LastModified: cve.NVDTime{Time: time.Now()},
					Metrics:      &cve.NVDMetrics{},
				}})
			}
			resp := cve.NVDResponse{
				Format:          "NVD_CVE",
				ResultsPerPage:  perPage,
				StartIndex:      startIdx,
				TotalResults:    total,
				Vulnerabilities: vulns,
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}),
	)
	defer srv.Close()

	c := cve.NewNVDClient(
		cve.NVDClientConfig{BaseURL: srv.URL, APIKey: "test-key"},
	)
	end := time.Now().UTC()
	start := end.Add(-2 * time.Hour)

	resp, err := c.Fetch(context.Background(), start, end)
	require.NoError(t, err)
	require.Len(t, resp.Vulnerabilities, total, "every page should be combined")
	require.Equal(t, total, resp.TotalResults)
	require.GreaterOrEqual(
		t,
		hits.Load(),
		int32(3),
		"4500/2000 needs >=3 page calls",
	)
}

func TestNVDClient_AnAnswerWithoutItsCVEsIsAnError(t *testing.T) {
	for answer, isError := range map[string]bool{
		`{"totalResults":0,"format":"NVD_CVE","vulnerabilities":[]}`: false,
		`{"totalResults":3,"format":"NVD_CVE","vulnerabilities":[]}`: true,
		`{"totalResults":3,"format":"NVD_CVE","cves":[{},{},{}]}`:    true,
		`{"error":"try again later"}`:                                true,
	} {
		_, err := fetchCVEs(t, answer)
		require.Equal(t, isError, err != nil, answer)
	}
}
