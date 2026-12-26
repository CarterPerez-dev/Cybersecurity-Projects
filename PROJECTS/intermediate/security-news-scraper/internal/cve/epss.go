// ©AngelaMos | 2026
// epss.go

package cve

import (
	"context"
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
		if err1 != nil || err2 != nil {
			continue
		}
		out[d.CVE] = EPSSScore{EPSS: epss, Percentile: percentile}
	}
	return out, nil
}

type epssRaw struct {
	Data []struct {
		CVE        string `json:"cve"`
		EPSS       string `json:"epss"`
		Percentile string `json:"percentile"`
	} `json:"data"`
}
