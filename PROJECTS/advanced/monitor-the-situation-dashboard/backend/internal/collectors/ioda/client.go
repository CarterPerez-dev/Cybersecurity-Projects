// ©AngelaMos | 2026
// client.go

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

	// IODA lists the oldest events first and stops after 500 unless it is told
	// otherwise. When its probes fail, a single day has 200.
	maxEvents = "5000"

	// When the probes start again after a failure, the readings are far too low
	// at first. In Egypt that has lasted for more than an hour.
	settlingTime = 2 * time.Hour
)

// Signal is something that IODA measures in every country.
type Signal string

const (
	// Pings is the number of /24 networks that answer one.
	Pings Signal = "ping-slash24"

	// Searches is the number of searches on Google in half an hour.
	Searches Signal = "gtr"

	// Routes is the number of /24 networks that other networks have a route to.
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

// FetchDrops returns the drops in the pings that went on at some time between
// from and until, also those that began before, by up to the extension. IODA has a
// list for the routes as well, but it reports a country for 1% fewer of them
// already.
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

// FetchReadings leaves out the times for which IODA has no usable number. Nothing
// is left if it does not have the signal for a country.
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
	if err := hx.GetJSON(ctx, path, query, &answer); err != nil {
		return nil, err
	}
	if answer.Data == nil {
		return nil, fmt.Errorf("no data, error %q", answer.Error)
	}
	return answer.Data, nil
}
