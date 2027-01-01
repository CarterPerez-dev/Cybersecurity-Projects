/*
©AngelaMos | 2026
client.go

Client for the API of IODA, the outage detection of Georgia Tech

FetchDrops returns the list of times at which fewer networks of a country than
usual answered a ping. IODA puts the oldest first and stops after 500 unless it
is told otherwise, so a limit that is too low loses the newest ones.
FetchReadings returns what IODA has measured in one country, without the times
for which it has no number. The pings of the two hours after such a gap are left
out as well.

Key exports:
  Client, NewClient, ClientConfig - Sends the requests
  Signal - What IODA measures: networks that answer Pings, Searches on Google,
    and networks that others have Routes to

Connects to:
  collector.go, confirm.go - fetch the list and the signals through Fetcher
  drops.go, signal.go - Drop and Reading are the results
  client.go (httpx) - limits and repeats the requests
*/

package ioda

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
	defaultIODABaseURL = "https://api.ioda.inetintel.cc.gatech.edu"
	pathEvents         = "/v2/outages/events"
	pathSignal         = "/v2/signals/raw/country/"
	defaultIODARate    = time.Second
	defaultIODABurst   = 10
	defaultIODABudget  = 5
	defaultIODABreaker = 60 * time.Second

	maxEvents      = "5000"
	maxAnswerBytes = 16 << 20

	settlingTime = 2 * time.Hour
)

type Signal string

const (
	Pings Signal = "ping-slash24"

	Searches Signal = "gtr"

	Routes Signal = "bgp"
)

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultIODABaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "ioda",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultIODARate),
			Burst:                    defaultIODABurst,
			ConsecutiveFailureBudget: defaultIODABudget,
			BreakerTimeout:           defaultIODABreaker,
		}),
	}
}

type event struct {
	Entity struct {
		Code string `json:"code"`
	} `json:"entity"`
	From  int64 `json:"from"`
	Until int64 `json:"until"`
}

type series struct {
	From   int64      `json:"from"`
	Step   int64      `json:"step"`
	Values []*float64 `json:"values"`
}

func (c *Client) FetchDrops(
	ctx context.Context,
	from, until time.Time,
	extension time.Duration,
) ([]Drop, error) {
	query := window(Pings, from, until)
	query.Set("extendWindow",
		strconv.FormatInt(int64(extension.Seconds()), 10))
	query.Set("entityType", "country")
	query.Set("format", "ioda")
	query.Set("limit", maxEvents)
	reported, err := fetch[event](ctx, c.hx, pathEvents, query)
	if err != nil {
		return nil, fmt.Errorf("ioda events: %w", err)
	}
	drops := make([]Drop, 0, len(reported))
	for _, e := range reported {
		if e.Entity.Code == "" || e.From <= 0 || e.Until < e.From {
			return nil, fmt.Errorf(
				"ioda events: %+v has no country or no time", e)
		}
		drops = append(drops, Drop{
			Country: e.Entity.Code,
			Start:   time.Unix(e.From, 0).UTC(),
			End:     time.Unix(e.Until, 0).UTC(),
		})
	}
	return drops, nil
}

func (c *Client) FetchReadings(
	ctx context.Context,
	signal Signal,
	country string,
	from, until time.Time,
) ([]Reading, error) {
	groups, err := fetch[[]series](ctx, c.hx,
		pathSignal+url.PathEscape(country), window(signal, from, until))
	if err != nil {
		return nil, fmt.Errorf("ioda %s of %s: %w", signal, country, err)
	}
	settling := time.Duration(0)
	if signal == Pings {
		settling = settlingTime
	}
	readings := []Reading{}
	for _, group := range groups {
		for _, s := range group {
			var settled time.Time
			for i, value := range s.Values {
				at := time.Unix(s.From+int64(i)*s.Step, 0).UTC()
				switch {
				case value == nil:
					settled = at.Add(settling)
				case at.After(settled):
					readings = append(readings, Reading{At: at, Value: *value})
				}
			}
		}
	}
	return readings, nil
}

func window(signal Signal, from, until time.Time) url.Values {
	return url.Values{
		"datasource": []string{string(signal)},
		"from":       []string{strconv.FormatInt(from.Unix(), 10)},
		"until":      []string{strconv.FormatInt(until.Unix(), 10)},
	}
}

func fetch[T any](
	ctx context.Context,
	hx *httpx.Client,
	path string,
	query url.Values,
) ([]T, error) {
	var answer struct {
		Error string `json:"error"`
		Data  []T    `json:"data"`
	}
	if err := hx.GetJSON(
		ctx, path, query, maxAnswerBytes, &answer,
	); err != nil {
		return nil, err
	}
	if answer.Data == nil {
		return nil, fmt.Errorf("no data, error %q", answer.Error)
	}
	return answer.Data, nil
}
