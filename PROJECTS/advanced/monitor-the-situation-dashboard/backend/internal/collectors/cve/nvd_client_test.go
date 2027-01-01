/*
©AngelaMos | 2026
nvd_client_test.go

Tests for the NVD client, against a local server in place of NVD

Several of them use an answer with five CVEs that NVD has sent. One renames
each field in it that the client needs, to see that the change is noticed.

Tests:
  The request has the API key, and both times in UTC
  No 30 seconds have more requests than NVD allows
  The rating is that of CVSS 3.1, or else that of 3.0 or 4.0
  A rating can be missing or zero, but one without a possible score is none
  An answer of several pages is put together
  A CVE that cannot be used is left out and logged, and the others stay
  One line in the log is enough for all of them, and none if there is an error
  An answer without its CVEs or without a field that is needed is an error

Connects to:
  nvd_client.go - the code under test
*/

package cve_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
)

func TestNVDClient_AsksForTheChangesBetweenTwoTimes(t *testing.T) {
	asked := make(chan *http.Request, 1)
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked <- r
			_, _ = w.Write([]byte(recorded(t)))
		}),
	)
	defer srv.Close()
	inParis := time.FixedZone("CET", 60*60)

	resp, err := cve.NewNVDClient(
		cve.NVDClientConfig{BaseURL: srv.URL, APIKey: "test-key"},
	).Fetch(t.Context(),
		time.Date(2026, 12, 27, 0, 0, 0, 0, inParis),
		time.Date(2026, 12, 27, 6, 0, 0, 0, inParis))
	require.NoError(t, err)
	require.Len(t, resp.Vulnerabilities, 5)

	request := <-asked
	require.Equal(t, "test-key", request.Header.Get("apiKey"))
	require.Equal(t, "2026-12-26T23:00:00.000",
		request.URL.Query().Get("lastModStartDate"))
	require.Equal(t, "2026-12-27T05:00:00.000",
		request.URL.Query().Get("lastModEndDate"))
}

type upstream func(*http.Request) *http.Response

func (u upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	return u(r), nil
}

func TestNVDClient_StaysWithinTheRequestsThatNVDAllows(t *testing.T) {
	const window = 30 * time.Second
	for key, allowed := range map[string]int{"": 5, "test-key": 50} {
		synctest.Test(t, func(t *testing.T) {
			sent := []time.Time{}
			usual := http.DefaultTransport
			defer func() { http.DefaultTransport = usual }()
			http.DefaultTransport = upstream(
				func(*http.Request) *http.Response {
					sent = append(sent, time.Now())
					return &http.Response{
						StatusCode: http.StatusOK,
						Body: io.NopCloser(strings.NewReader(
							`{"format":"NVD_CVE","vulnerabilities":[]}`)),
					}
				})
			client := cve.NewNVDClient(cve.NVDClientConfig{APIKey: key})
			for range 3 * allowed {
				_, err := client.Fetch(t.Context(), time.Now(), time.Now())
				require.NoError(t, err)
			}
			for i, at := range sent[allowed:] {
				require.Greater(t, at.Sub(sent[i]), window, "key %q", key)
			}
		})
	}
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

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	usual := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() {
		slog.SetDefault(usual)
		log.SetOutput(os.Stderr)
	})
	return &logged
}

func TestNVDClient_LeavesOutACVEThatCannotBeUsed(t *testing.T) {
	const (
		id        = "CVE-2026-138229"
		published = `"published":"2026-12-27T01:18:00.423"`
		modified  = `"lastModified":"2026-12-27T01:18:00.423"`
	)
	for name, tc := range map[string]struct{ field, instead, logged string }{
		"no date":            {published, `"vulnStatus":"Received"`, id},
		"no date of change":  {modified, `"vulnStatus":"Received"`, id},
		"a date that is not": {published, `"published":"soon"`, id},
		"a number for a date": {
			modified, `"lastModified":1798333080423`, id,
		},
		"a change that is still to come": {
			modified, `"lastModified":"2126-12-27T01:18:00.423"`, id,
		},
		"no ID": {`"id":"` + id + `"`, `"id":""`, "no ID in"},
	} {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			require.Contains(t, recorded(t), tc.field)
			resp, err := fetchCVEs(t,
				strings.Replace(recorded(t), tc.field, tc.instead, 1))
			require.NoError(t, err)

			ids := []string{}
			for _, v := range resp.Vulnerabilities {
				ids = append(ids, v.CVE.ID)
			}
			require.ElementsMatch(t, []string{
				"CVE-2026-141579", "CVE-2026-142757", "CVE-2026-159222",
				"CVE-2026-160138",
			}, ids)
			require.Contains(t, logged.String(), "CVEs left out")
			require.Contains(t, logged.String(), tc.logged)
		})
	}
}

func TestNVDClient_OneLineIsEnoughForAllThatAreLeftOut(t *testing.T) {
	const (
		entry = `{"cve":{"id":"CVE-2026-%04d","%s":"2026-12-27T01:18:00.423",
			"lastModified":"2026-12-27T01:18:00.423","metrics":{}}}`
		pageOf   = `{"totalResults":%d,"format":"NVD_CVE","vulnerabilities":[%s]}`
		unusable = 1999
	)
	cves := make([]string, unusable)
	for i := range cves {
		cves[i] = fmt.Sprintf(entry, i, "publishedDate")
	}

	logged := captureLog(t)
	_, err := fetchCVEs(t,
		fmt.Sprintf(pageOf, unusable, strings.Join(cves, ",")))
	require.EqualError(t, err,
		"nvd fetch page 0: all 1999 CVEs are unusable: no date")
	require.Empty(t, logged.String())

	cves = append(cves, fmt.Sprintf(entry, unusable, "published"))
	resp, err := fetchCVEs(t,
		fmt.Sprintf(pageOf, len(cves), strings.Join(cves, ",")))
	require.NoError(t, err)
	require.Len(t, resp.Vulnerabilities, 1)
	require.Equal(t, 1, strings.Count(logged.String(), "\n"))
	require.Contains(t, logged.String(), "count=1999")
	require.Contains(t, logged.String(), "CVE-2026-0000")
	require.NotContains(t, logged.String(), "CVE-2026-0005")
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

func TestNVDClient_ARatingWithoutAPossibleScoreIsNoRating(t *testing.T) {
	for _, instead := range []string{"", `"baseScore":100.0,`} {
		resp, err := fetchCVEs(t,
			strings.Replace(recorded(t), `"baseScore":7.0,`, instead, 1))
		require.NoError(t, err)
		require.Len(t, resp.Vulnerabilities, 5)
		require.Equal(t, "CVE-2026-141579", resp.Vulnerabilities[0].CVE.ID)
		score, severity := resp.Vulnerabilities[0].PrimarySeverity()
		require.Zero(t, score)
		require.Empty(t, severity)
	}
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
	until := time.Now().UTC()
	since := until.Add(-2 * time.Hour)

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
					Published:    cve.NVDTime{Time: since},
					LastModified: cve.NVDTime{Time: since},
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

	resp, err := c.Fetch(context.Background(), since, until)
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
