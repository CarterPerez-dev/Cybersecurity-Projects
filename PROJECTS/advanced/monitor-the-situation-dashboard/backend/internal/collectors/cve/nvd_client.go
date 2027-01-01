/*
©AngelaMos | 2026
nvd_client.go

Client for the CVE API of NVD

Fetch returns every CVE that was changed between two times, however many pages
that takes. NVD allows 50 requests in 30 seconds with an API key and 5 without
one. A burst counts towards that, so nvdInterval spreads what is left of it. A
CVE that lacks what the dashboard needs, such as its dates, is left out. So is
one that was changed after the time that was asked for, because that date cannot
be right. The log has one line for each page that had such CVEs. If none is
left, or no CVE has a field that the page shows, the answer is an error.
PrimarySeverity picks one of the ratings of a CVE.

Key exports:
  NVDClient, NewNVDClient, NVDClientConfig - Sends the requests
  NVDResponse, NVDVulnRoot - An answer, and a CVE in it with PrimarySeverity()
  NVDTime - Time that NVD writes without a zone, read as UTC

Connects to:
  collector.go - fetches what has changed since the last poll
  client.go (httpx) - limits and repeats the requests
  complete.go (httpx) - Complete() fails if no rating has its score
*/

package cve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultNVDBaseURL    = "https://services.nvd.nist.gov"
	pathNVDCVE2          = "/rest/json/cves/2.0"
	defaultNVDBudget     = 5
	defaultNVDBreakerWin = 120 * time.Second
	nvdTimeFormat        = "2006-01-02T15:04:05.000"
	nvdAPIKeyHeader      = "apiKey"
	nvdFormat            = "NVD_CVE"
	nvdResultsPerPage    = 2000
	maxNVDPageBytes      = 64 << 20
	severityNone         = "NONE"
	maxCVSS              = 10
	maxLoggedCVEs        = 5

	nvdWindow          = 30 * time.Second
	nvdRequests        = 50
	nvdBurst           = 5
	nvdKeylessRequests = 5
	nvdKeylessBurst    = 1
)

type NVDClientConfig struct {
	BaseURL string
	APIKey  string
}

type NVDClient struct {
	hx *httpx.Client
}

func NewNVDClient(cfg NVDClientConfig) *NVDClient {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultNVDBaseURL
	}
	requests, burst := nvdRequests, nvdBurst
	if cfg.APIKey == "" {
		requests, burst = nvdKeylessRequests, nvdKeylessBurst
	}
	return &NVDClient{
		hx: httpx.New(httpx.Config{
			Name:                     "nvd",
			BaseURL:                  cfg.BaseURL,
			APIKey:                   cfg.APIKey,
			APIKeyHeader:             nvdAPIKeyHeader,
			Rate:                     rate.Every(nvdInterval(requests, burst)),
			Burst:                    burst,
			ConsecutiveFailureBudget: defaultNVDBudget,
			BreakerTimeout:           defaultNVDBreakerWin,
		}),
	}
}

func nvdInterval(requests, burst int) time.Duration {
	return nvdWindow / time.Duration(requests-burst)
}

type NVDResponse struct {
	Format          string        `json:"format"`
	ResultsPerPage  int           `json:"resultsPerPage"`
	StartIndex      int           `json:"startIndex"`
	TotalResults    int           `json:"totalResults"`
	Vulnerabilities []NVDVulnRoot `json:"vulnerabilities"`
}

type NVDVulnRoot struct {
	CVE NVDCVE `json:"cve"`
}

type NVDCVE struct {
	ID           string      `json:"id"`
	Published    NVDTime     `json:"published"`
	LastModified NVDTime     `json:"lastModified"`
	Metrics      *NVDMetrics `json:"metrics"`
}

type NVDTime struct {
	time.Time
}

func (t *NVDTime) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if s == "" || s == "null" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999",
		"2006-01-02T15:04:05",
	} {
		if parsed, err := time.Parse(layout, s); err == nil {
			t.Time = parsed.UTC()
			return nil
		}
	}
	return fmt.Errorf("nvd time: unrecognized format %q", s)
}

type NVDMetrics struct {
	CVSSv31 []NVDMetricEntry `json:"cvssMetricV31"`
	CVSSv30 []NVDMetricEntry `json:"cvssMetricV30"`
	CVSSv40 []NVDMetricEntry `json:"cvssMetricV40"`
}

type NVDMetricEntry struct {
	CVSSData NVDCVSSData `json:"cvssData"`
}

type NVDCVSSData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

func (c *NVDClient) Fetch(
	ctx context.Context,
	start, end time.Time,
) (NVDResponse, error) {
	combined := NVDResponse{}
	startIdx := 0

	for page := 0; ; page++ {
		q := url.Values{
			"lastModStartDate": []string{start.UTC().Format(nvdTimeFormat)},
			"lastModEndDate":   []string{end.UTC().Format(nvdTimeFormat)},
			"resultsPerPage":   []string{strconv.Itoa(nvdResultsPerPage)},
			"startIndex":       []string{strconv.Itoa(startIdx)},
		}
		var pageResp struct {
			Format          string            `json:"format"`
			TotalResults    int               `json:"totalResults"`
			Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
		}
		if err := c.hx.GetJSON(
			ctx, pathNVDCVE2, q, maxNVDPageBytes, &pageResp,
		); err != nil {
			return NVDResponse{}, fmt.Errorf("nvd fetch page %d: %w", page, err)
		}
		if pageResp.Format != nvdFormat {
			return NVDResponse{}, fmt.Errorf(
				"nvd fetch page %d: format %q", page, pageResp.Format)
		}
		cves, err := usableCVEs(pageResp.Vulnerabilities, end)
		if err != nil {
			return NVDResponse{}, fmt.Errorf("nvd fetch page %d: %w", page, err)
		}
		combined.Vulnerabilities = append(combined.Vulnerabilities, cves...)
		combined.TotalResults = pageResp.TotalResults

		fetched := len(pageResp.Vulnerabilities)
		startIdx += fetched
		hasAll := startIdx >= pageResp.TotalResults
		if fetched > pageResp.TotalResults || fetched == 0 && !hasAll {
			return NVDResponse{}, fmt.Errorf(
				"nvd fetch page %d: %d of %d CVEs",
				page, startIdx, pageResp.TotalResults)
		}
		if hasAll {
			break
		}
	}
	combined.ResultsPerPage = len(combined.Vulnerabilities)
	combined.StartIndex = 0
	return combined, nil
}

func (v NVDVulnRoot) PrimarySeverity() (float64, string) {
	rating, _ := v.rating()
	if !rating.isComplete() {
		return 0, ""
	}
	return rating.BaseScore, rating.BaseSeverity
}

func (v NVDVulnRoot) hasMetrics() bool { return v.CVE.Metrics != nil }

func (v NVDVulnRoot) rating() (rating NVDCVSSData, isRated bool) {
	if !v.hasMetrics() {
		return NVDCVSSData{}, false
	}
	m := v.CVE.Metrics
	for _, ratings := range [][]NVDMetricEntry{
		m.CVSSv31, m.CVSSv30, m.CVSSv40,
	} {
		if len(ratings) > 0 {
			return ratings[0].CVSSData, true
		}
	}
	return NVDCVSSData{}, false
}

func (d NVDCVSSData) isComplete() bool {
	return d.BaseSeverity == severityNone ||
		d.BaseSeverity != "" && d.BaseScore > 0 && d.BaseScore <= maxCVSS
}

func usableCVEs(
	entries []json.RawMessage,
	askedUntil time.Time,
) ([]NVDVulnRoot, error) {
	cves := make([]NVDVulnRoot, 0, len(entries))
	leftOut := []string{}
	var reason error
	for _, entry := range entries {
		v, err := readCVE(entry, askedUntil)
		if err != nil {
			leftOut = append(leftOut, v.CVE.ID)
			reason = err
			continue
		}
		cves = append(cves, v)
	}
	if len(leftOut) > 0 && len(cves) == 0 {
		return nil, fmt.Errorf(
			"all %d CVEs are unusable: %w", len(leftOut), reason)
	}
	if len(leftOut) > 0 {
		slog.Warn("nvd: CVEs left out", "count", len(leftOut),
			"first_ids", leftOut[:min(len(leftOut), maxLoggedCVEs)],
			"last_err", reason)
	}
	if len(cves) > 0 && !slices.ContainsFunc(cves, NVDVulnRoot.hasMetrics) {
		return nil, fmt.Errorf("no metrics in %d CVEs", len(cves))
	}

	ratings := []NVDCVSSData{}
	for _, v := range cves {
		if rating, isRated := v.rating(); isRated {
			ratings = append(ratings, rating)
		}
	}
	_, err := httpx.Complete("nvd", ratings, NVDCVSSData.isComplete)
	return cves, err
}

func readCVE(
	entry json.RawMessage,
	askedUntil time.Time,
) (NVDVulnRoot, error) {
	var v NVDVulnRoot
	if err := json.Unmarshal(entry, &v); err != nil {
		return v, err
	}
	if v.CVE.ID == "" {
		return v, fmt.Errorf("no ID in %.200s", entry)
	}
	changed := v.CVE.LastModified
	if v.CVE.Published.IsZero() || changed.IsZero() {
		return v, errors.New("no date")
	}
	if changed.After(askedUntil) {
		return v, fmt.Errorf("changed on %s, later than what was asked for",
			changed.Format(time.DateOnly))
	}
	return v, nil
}
