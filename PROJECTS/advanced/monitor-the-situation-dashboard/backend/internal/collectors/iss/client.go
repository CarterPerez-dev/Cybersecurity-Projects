/*
©AngelaMos | 2026
client.go

Client for the position and the orbit of the ISS

FetchPosition asks wheretheiss.at where the station is. An answer that lacks one
of the values is an error. FetchTLE downloads the two lines of orbital elements
from CelesTrak, in a single attempt. It refuses lines that are damaged, that are
about another satellite or that are more than a week old.

Key exports:
  Client, NewClient, ClientConfig - Sends the requests to both services
  Position - Coordinates, altitude and speed, the payload of the events
  TLE - The two lines, and when they were downloaded

Connects to:
  collector.go - calls both methods through Fetcher
  tle.go - parseTLE() checks the two lines
  tle_store.go - keeps the TLE
  client.go (httpx) - limits the requests and repeats those for the position
*/

package iss

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultISSPositionURL = "https://api.wheretheiss.at"
	defaultISSTLEURL      = "https://celestrak.org"
	catalogNumber         = "25544"
	pathPosition          = "/v1/satellites/" + catalogNumber
	pathTLE               = "/NORAD/elements/gp.php"
	defaultISSRate        = 200 * time.Millisecond
	defaultISSBurst       = 5
	defaultISSBudget      = 5
	defaultISSBreaker     = 60 * time.Second
	maxPositionBytes      = 64 << 10
	maxTLEBytes           = 4 << 10
	maxOrbitAge           = 7 * day
)

type Position struct {
	Latitude  float64   `json:"latitude"`
	Longitude float64   `json:"longitude"`
	Altitude  float64   `json:"altitude"`
	Velocity  float64   `json:"velocity"`
	Timestamp int64     `json:"timestamp"`
	FetchedAt time.Time `json:"fetched_at"`
}

type TLE struct {
	Line1     string    `json:"line1"`
	Line2     string    `json:"line2"`
	FetchedAt time.Time `json:"fetched_at"`
}

type ClientConfig struct {
	PositionBaseURL string
	TLEBaseURL      string
}

type Client struct {
	pos *httpx.Client
	tle *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.PositionBaseURL == "" {
		cfg.PositionBaseURL = defaultISSPositionURL
	}
	if cfg.TLEBaseURL == "" {
		cfg.TLEBaseURL = defaultISSTLEURL
	}
	return &Client{
		pos: httpx.New(httpx.Config{
			Name:                     "iss-position",
			BaseURL:                  cfg.PositionBaseURL,
			Rate:                     rate.Every(defaultISSRate),
			Burst:                    defaultISSBurst,
			ConsecutiveFailureBudget: defaultISSBudget,
			BreakerTimeout:           defaultISSBreaker,
		}),
		tle: httpx.New(httpx.Config{
			Name:                     "iss-tle",
			BaseURL:                  cfg.TLEBaseURL,
			Rate:                     rate.Every(time.Second),
			Burst:                    1,
			ConsecutiveFailureBudget: defaultISSBudget,
			BreakerTimeout:           defaultISSBreaker,
			MaxRetryElapsed:          httpx.OneAttempt,
		}),
	}
}

func (c *Client) FetchPosition(ctx context.Context) (Position, error) {
	var answer struct {
		Latitude  *float64 `json:"latitude"`
		Longitude *float64 `json:"longitude"`
		Altitude  float64  `json:"altitude"`
		Velocity  float64  `json:"velocity"`
		Timestamp int64    `json:"timestamp"`
	}
	if err := c.pos.GetJSON(
		ctx, pathPosition, nil, maxPositionBytes, &answer,
	); err != nil {
		return Position{}, fmt.Errorf("fetch iss position: %w", err)
	}
	if answer.Latitude == nil || answer.Longitude == nil ||
		answer.Altitude == 0 || answer.Velocity == 0 || answer.Timestamp == 0 {
		return Position{}, errors.New("iss position: incomplete answer")
	}
	return Position{
		Latitude:  *answer.Latitude,
		Longitude: *answer.Longitude,
		Altitude:  answer.Altitude,
		Velocity:  answer.Velocity,
		Timestamp: answer.Timestamp,
		FetchedAt: time.Now().UTC(),
	}, nil
}

func (c *Client) FetchTLE(ctx context.Context) (TLE, error) {
	q := map[string][]string{
		"CATNR":  {catalogNumber},
		"FORMAT": {"TLE"},
	}
	body, err := c.tle.GetBytes(ctx, pathTLE, q, maxTLEBytes)
	if err != nil {
		return TLE{}, fmt.Errorf("fetch iss tle: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \r")
	}
	if len(lines) != 3 {
		return TLE{}, fmt.Errorf("iss tle: unexpected answer %q", body)
	}
	satellite, epoch, err := parseTLE(lines[1], lines[2])
	if err != nil {
		return TLE{}, fmt.Errorf("iss tle: %w in %q", err, body)
	}
	if satellite != catalogNumber {
		return TLE{}, fmt.Errorf("iss tle: satellite %s in %q", satellite, body)
	}
	if time.Since(epoch) > maxOrbitAge {
		return TLE{}, fmt.Errorf("iss tle: none since %s",
			epoch.Format(time.RFC3339))
	}
	return TLE{
		Line1: lines[1], Line2: lines[2], FetchedAt: time.Now().UTC(),
	}, nil
}
