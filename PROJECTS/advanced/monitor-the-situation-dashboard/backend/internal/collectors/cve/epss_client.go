/*
©AngelaMos | 2026
epss_client.go

Client for the EPSS scores of FIRST

LookupBatch asks for up to 100 CVEs with each request. A score that it cannot
read, or that is more than four days old, is logged and left out. Only if none
is left is that an error, because then FIRST has probably changed the format or
stopped publishing.

Key exports:
  EPSSClient, NewEPSSClient, EPSSClientConfig - Sends the requests
  EPSSScore - Score and percentile of a CVE, as numbers between 0 and 1

Connects to:
  collector.go - looks up the scores of changed and of recent CVEs
  client.go (httpx) - limits and repeats the requests
*/

package cve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	epssBatchSize         = 100
	defaultEPSSBaseURL    = "https://api.first.org"
	pathEPSS              = "/data/v1/epss"
	epssStatusOK          = "OK"
	defaultEPSSRate       = 500 * time.Millisecond
	defaultEPSSBurst      = 5
	defaultEPSSBudget     = 5
	defaultEPSSBreakerWin = 60 * time.Second
	maxScoreAge           = 4 * 24 * time.Hour
	maxScoreBytes         = 1 << 20
)

type EPSSClientConfig struct {
	BaseURL string
}

type EPSSClient struct {
	hx *httpx.Client
}

func NewEPSSClient(cfg EPSSClientConfig) *EPSSClient {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultEPSSBaseURL
	}
	return &EPSSClient{
		hx: httpx.New(httpx.Config{
			Name:                     "epss",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultEPSSRate),
			Burst:                    defaultEPSSBurst,
			ConsecutiveFailureBudget: defaultEPSSBudget,
			BreakerTimeout:           defaultEPSSBreakerWin,
		}),
	}
}

type EPSSScore struct {
	CveID      string  `json:"cve"`
	Score      float64 `json:"-"`
	Percentile float64 `json:"-"`
	ScoreRaw   string  `json:"epss"`
	PctileRaw  string  `json:"percentile"`
	Date       string  `json:"date"`
}

func (s *EPSSScore) parse() (err error) {
	if s.CveID == "" {
		return errors.New("no CVE")
	}
	day, err := time.Parse(time.DateOnly, s.Date)
	if err != nil {
		return err
	}
	if time.Since(day) > maxScoreAge {
		return fmt.Errorf("the score of %s is outdated", s.Date)
	}
	if s.Score, err = parseShare(s.ScoreRaw); err != nil {
		return err
	}
	s.Percentile, err = parseShare(s.PctileRaw)
	return err
}

func parseShare(raw string) (float64, error) {
	share, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(share) || share < 0 || share > 1 {
		return 0, fmt.Errorf("%q is not between 0 and 1", raw)
	}
	return share, nil
}

type EPSSResponse struct {
	Status string      `json:"status"`
	Data   []EPSSScore `json:"data"`
}

func (c *EPSSClient) LookupBatch(
	ctx context.Context,
	cveIDs []string,
) (map[string]EPSSScore, error) {
	out := map[string]EPSSScore{}
	for i := 0; i < len(cveIDs); i += epssBatchSize {
		end := i + epssBatchSize
		if end > len(cveIDs) {
			end = len(cveIDs)
		}
		chunk := cveIDs[i:end]
		q := url.Values{"cve": []string{strings.Join(chunk, ",")}}
		var resp EPSSResponse
		if err := c.hx.GetJSON(
			ctx, pathEPSS, q, maxScoreBytes, &resp,
		); err != nil {
			return nil, fmt.Errorf("epss batch [%d:%d]: %w", i, end, err)
		}
		if resp.Status != epssStatusOK {
			return nil, fmt.Errorf(
				"epss batch [%d:%d]: status %q", i, end, resp.Status)
		}
		if resp.Data == nil {
			return nil, fmt.Errorf("epss batch [%d:%d]: no list", i, end)
		}
		var reason error
		skipped := 0
		for _, s := range resp.Data {
			if err := s.parse(); err != nil {
				skipped++
				reason = fmt.Errorf("%s: %w", s.CveID, err)
				continue
			}
			out[s.CveID] = s
		}
		if skipped > 0 && len(out) == 0 {
			return nil, fmt.Errorf(
				"epss batch [%d:%d]: no score in %d rows: %w",
				i, end, skipped, reason)
		}
		if skipped > 0 {
			slog.Warn("epss scores skipped", "count", skipped, "last", reason)
		}
	}
	return out, nil
}
