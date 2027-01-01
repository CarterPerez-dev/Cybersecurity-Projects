/*
©AngelaMos | 2026
client.go

Client for the earthquakes of the last day from USGS

Fetch reads the feed of all quakes with a magnitude of 2.5 or more. A quake
without an ID, a magnitude, a time or a depth is left out. A feed without any
quake is an error, and so is one in which no quake has a place or a list of
its IDs, because USGS has probably changed the format then.

Key exports:
  Client, NewClient, ClientConfig - Fetches the feed
  Feed, Metadata - The answer, and the time at which USGS made it
  Feature, Properties, Geometry - A quake, and the payload of its events

Connects to:
  collector.go - calls Fetch() and asks AllIDs() for every ID of a quake
  client.go (httpx) - limits and repeats the requests
  complete.go (httpx) - Complete() leaves out the incomplete quakes
*/

package usgs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultUSGSBaseURL = "https://earthquake.usgs.gov"
	pathQuakes2_5_day  = "/earthquakes/feed/v1.0/summary/2.5_day.geojson"
	defaultUSGSRate    = 100 * time.Millisecond
	defaultUSGSBurst   = 5
	defaultUSGSBudget  = 5
	defaultUSGSBreaker = 60 * time.Second
	maxFeedBytes       = 16 << 20
	lonLatDepth        = 3
)

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultUSGSBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "usgs",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultUSGSRate),
			Burst:                    defaultUSGSBurst,
			ConsecutiveFailureBudget: defaultUSGSBudget,
			BreakerTimeout:           defaultUSGSBreaker,
		}),
	}
}

type Feed struct {
	Type     string    `json:"type"`
	Metadata Metadata  `json:"metadata"`
	Features []Feature `json:"features"`
}

type Metadata struct {
	Generated int64 `json:"generated"`
}

func (m Metadata) GeneratedAt() time.Time {
	return time.UnixMilli(m.Generated).UTC()
}

type Feature struct {
	Type       string     `json:"type"`
	ID         string     `json:"id"`
	Properties Properties `json:"properties"`
	Geometry   Geometry   `json:"geometry"`
}

func (f Feature) AllIDs() []string {
	if f.listsItsID() {
		return f.listedIDs()
	}
	return append(f.listedIDs(), f.ID)
}

func (f Feature) listedIDs() []string {
	return strings.FieldsFunc(f.Properties.IDs, func(r rune) bool {
		return r == ','
	})
}

func (f Feature) listsItsID() bool {
	return slices.Contains(f.listedIDs(), f.ID)
}

type Properties struct {
	Mag     *float64 `json:"mag"`
	Place   string   `json:"place"`
	Time    int64    `json:"time"`
	Updated int64    `json:"updated"`
	Alert   string   `json:"alert"`
	Tsunami int      `json:"tsunami"`
	URL     string   `json:"url"`
	Type    string   `json:"type"`
	IDs     string   `json:"ids"`
}

func (p Properties) OccurredAt() time.Time {
	return time.UnixMilli(p.Time).UTC()
}

type Geometry struct {
	Type        string    `json:"type"`
	Coordinates []float64 `json:"coordinates"`
}

func (c *Client) Fetch(ctx context.Context) (Feed, error) {
	var feed Feed
	if err := c.hx.GetJSON(
		ctx, pathQuakes2_5_day, nil, maxFeedBytes, &feed,
	); err != nil {
		return Feed{}, fmt.Errorf("fetch usgs feed: %w", err)
	}
	if len(feed.Features) == 0 {
		return Feed{}, errors.New("usgs feed has no earthquakes")
	}
	complete, err := httpx.Complete(Name, feed.Features, Feature.isComplete)
	if err != nil {
		return Feed{}, fmt.Errorf("usgs feed: %w", err)
	}
	if !slices.ContainsFunc(complete, Feature.hasPlace) {
		return Feed{}, errors.New("usgs feed has no places")
	}
	if !slices.ContainsFunc(complete, Feature.listsItsID) {
		return Feed{}, errors.New("usgs feed has no lists of IDs")
	}
	feed.Features = complete
	return feed, nil
}

func (f Feature) isComplete() bool {
	return f.ID != "" && f.Properties.Mag != nil && f.Properties.Time > 0 &&
		len(f.Geometry.Coordinates) == lonLatDepth
}

func (f Feature) hasPlace() bool { return f.Properties.Place != "" }
