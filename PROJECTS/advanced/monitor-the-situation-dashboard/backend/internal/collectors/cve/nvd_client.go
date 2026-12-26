// ©AngelaMos | 2026
// nvd_client.go

package cve

import (
	"context"
	"fmt"
	"net/url"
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
	nvdResultsPerPage    = 2000

	// NVD allows 50 requests in 30 seconds with an API key and 5 without.
	nvdRate         = 600 * time.Millisecond
	nvdBurst        = 5
	nvdKeylessRate  = 6 * time.Second
	nvdKeylessBurst = 1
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
	interval, burst := nvdRate, nvdBurst
	if cfg.APIKey == "" {
		interval, burst = nvdKeylessRate, nvdKeylessBurst
	}
	return &NVDClient{
		hx: httpx.New(httpx.Config{
			Name:                     "nvd",
			BaseURL:                  cfg.BaseURL,
			APIKey:                   cfg.APIKey,
			APIKeyHeader:             nvdAPIKeyHeader,
			Rate:                     rate.Every(interval),
			Burst:                    burst,
			ConsecutiveFailureBudget: defaultNVDBudget,
			BreakerTimeout:           defaultNVDBreakerWin,
		}),
	}
}

type NVDResponse struct {
	ResultsPerPage  int           `json:"resultsPerPage"`
	StartIndex      int           `json:"startIndex"`
	TotalResults    int           `json:"totalResults"`
	Vulnerabilities []NVDVulnRoot `json:"vulnerabilities"`
}

type NVDVulnRoot struct {
	CVE NVDCVE `json:"cve"`
}

type NVDCVE struct {
	ID           string     `json:"id"`
	Published    NVDTime    `json:"published"`
	LastModified NVDTime    `json:"lastModified"`
	Metrics      NVDMetrics `json:"metrics"`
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

// Fetch returns every NVD CVE updated in [start, end], paging through the
// API as needed. NVD caps a single response at 2000 vulns; without
// pagination, big-disclosure days (Patch Tuesday) silently drop everything
// past the first page.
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
		var pageResp NVDResponse
		if err := c.hx.GetJSON(ctx, pathNVDCVE2, q, &pageResp); err != nil {
			return NVDResponse{}, fmt.Errorf("nvd fetch page %d: %w", page, err)
		}
		combined.Vulnerabilities = append(
			combined.Vulnerabilities,
			pageResp.Vulnerabilities...,
		)
		combined.TotalResults = pageResp.TotalResults

		fetched := len(pageResp.Vulnerabilities)
		if fetched == 0 {
			break
		}
		startIdx += fetched
		if startIdx >= pageResp.TotalResults {
			break
		}
	}
	combined.ResultsPerPage = len(combined.Vulnerabilities)
	combined.StartIndex = 0
	return combined, nil
}

// PrimarySeverity takes the CVSS 4.0 rating only if there is no CVSS 3 one,
// so that a threshold means the same for every CVE that has a CVSS 3 rating.
func (v NVDVulnRoot) PrimarySeverity() (float64, string) {
	m := v.CVE.Metrics
	for _, ratings := range [][]NVDMetricEntry{
		m.CVSSv31, m.CVSSv30, m.CVSSv40,
	} {
		if len(ratings) > 0 {
			rating := ratings[0].CVSSData
			return rating.BaseScore, rating.BaseSeverity
		}
	}
	return 0, ""
}
