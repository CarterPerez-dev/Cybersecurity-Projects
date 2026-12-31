/*
©AngelaMos | 2026
epss.go

Client for EPSS, the chance that a CVE is exploited within 30 days

EPSS answers with at most 100 scores unless a request asks for more, and a list
of CVEs over 2,000 characters, about 130 IDs, always gets none. Neither is an
error, so a larger batch would lose scores unnoticed. The numbers arrive as
strings, and a CVE without a score is left out. An empty list of scores counts
only with status-code 200 in the body, because an error can bring one as well.

Key exports:
  EPSSClient, EPSSScore - The client, and a chance with its percentile
  EPSSBatchSize - The most CVEs for one request

Connects to:
  enrich.go (cmd) - creates the client
  enrich.go (enrich) - splits the CVEs into batches and calls Fetch
  http.go (cve) - getJSON sends the request
*/

package cve

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/time/rate"
)

const (
	EPSSEndpoint  = "https://api.first.org/data/v1/epss"
	EPSSBatchSize = 100

	epssRate = 5
)

type EPSSScore struct {
	EPSS       float64
	Percentile float64
}

type EPSSClient struct {
	http    *http.Client
	baseURL string
	limiter *rate.Limiter
}

func NewEPSSClient(client *http.Client, baseURL string) *EPSSClient {
	return &EPSSClient{
		http:    client,
		baseURL: baseURL,
		limiter: rate.NewLimiter(rate.Limit(epssRate), 1),
	}
}

func (c *EPSSClient) Fetch(ctx context.Context, batch []string) (map[string]EPSSScore, error) {
	if err := waitTurn(ctx, c.limiter); err != nil {
		return nil, err
	}
	endpoint := c.baseURL + "?" + url.Values{"cve": {strings.Join(batch, ",")}}.Encode()
	var raw epssRaw
	if _, err := getJSON(ctx, c.http, endpoint, nil, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]EPSSScore, len(raw.Data))
	for _, d := range raw.Data {
		epss, err1 := strconv.ParseFloat(d.EPSS, 64)
		percentile, err2 := strconv.ParseFloat(d.Percentile, 64)
		if d.CVE == "" || err1 != nil || err2 != nil {
			continue
		}
		out[d.CVE] = EPSSScore{EPSS: epss, Percentile: percentile}
	}
	switch {
	case raw.StatusCode != 0 && raw.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("cve: %s answers with status %d and %q", c.baseURL, raw.StatusCode, shorten(raw.Message))
	case len(out) == 0 && (raw.Data == nil || len(raw.Data) > 0 || raw.StatusCode == 0):
		return nil, fmt.Errorf("cve: %s has no list of scores", c.baseURL)
	}
	return out, nil
}

type epssRaw struct {
	StatusCode int    `json:"status-code"`
	Message    string `json:"message"`
	Data       []struct {
		CVE        string `json:"cve"`
		EPSS       string `json:"epss"`
		Percentile string `json:"percentile"`
	} `json:"data"`
}
