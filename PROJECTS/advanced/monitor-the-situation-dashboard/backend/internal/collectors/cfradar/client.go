/*
©AngelaMos | 2026
client.go

Client for the outages and BGP hijacks on Cloudflare Radar

FetchOutages asks for the last four weeks and FetchHijacks for the last day,
each for 100 entries at most. Cloudflare does not say whether a range selects
outages by their start, so it has to reach back to the start of those that are
not over yet. The fields get the names that the page and the alert rules use. An
entry that lacks one they need is left out. If all of them do, the answer is an
error, but an empty list only means that it was quiet.

Key exports:
  Client, NewClient, ClientConfig - Sends the requests with an API token
  HijackEvent - A hijack as it is stored, sent to browsers and seen by rules

Connects to:
  collector.go - calls both methods through Fetcher
  outage.go - Outage is the type of an outage
  client.go (httpx) - limits and repeats the requests
  complete.go (httpx) - Complete() leaves out the incomplete entries
*/

package cfradar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultCFBaseURL = "https://api.cloudflare.com"
	defaultCFRate    = 250 * time.Millisecond
	defaultCFBurst   = 5
	defaultCFBudget  = 5
	defaultCFBreaker = 60 * time.Second
	pathRadarOutages = "/client/v4/radar/annotations/outages"
	pathRadarHijacks = "/client/v4/radar/bgp/hijacks/events"
	hijackDateRange  = "1d"
	maxResults       = "100"
	sortByTime       = "TIME"
	sortNewestFirst  = "DESC"
	radarTimeLayout  = "2006-01-02T15:04:05"
	maxAnswerBytes   = 4 << 20

	outageDateRange = "4w"
)

type ClientConfig struct {
	BaseURL     string
	BearerToken string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultCFBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "cfradar",
			BaseURL:                  cfg.BaseURL,
			BearerToken:              cfg.BearerToken,
			Rate:                     rate.Every(defaultCFRate),
			Burst:                    defaultCFBurst,
			ConsecutiveFailureBudget: defaultCFBudget,
			BreakerTimeout:           defaultCFBreaker,
		}),
	}
}

type HijackBody struct {
	Events []HijackEvent
}

type HijackEvent struct {
	ID              int64     `json:"id"`
	DetectedAt      time.Time `json:"detectedAt"`
	StartedAt       time.Time `json:"startedAt"`
	DurationSec     int32     `json:"duration"`
	Confidence      int16     `json:"confidenceScore"`
	HijackerASN     int64     `json:"hijackerAsn"`
	HijackerCountry string    `json:"hijackerCountry,omitempty"`
	VictimASNs      []int64   `json:"victimAsns"`
	Prefixes        []string  `json:"prefixes"`
}

type ErrorEntry struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type radarEnvelope[T any] struct {
	Success bool         `json:"success"`
	Result  T            `json:"result"`
	Errors  []ErrorEntry `json:"errors"`
}

type radarOutages struct {
	Annotations []radarOutage `json:"annotations"`
}

type radarOutage struct {
	ID        string          `json:"id"`
	StartDate radarTime       `json:"startDate"`
	EndOrNull json.RawMessage `json:"endDate"`
	Locations []string        `json:"locations"`
	ASNs      []int64         `json:"asns"`
	Outage    struct {
		Cause string `json:"outageCause"`
		Type  string `json:"outageType"`
	} `json:"outage"`
}

func (o radarOutage) isComplete() bool {
	return o.ID != "" && !o.StartDate.IsZero() && o.Locations != nil
}

func (o radarOutage) hasEndAndCause() bool {
	return o.EndOrNull != nil && o.Outage.Cause != ""
}

type radarHijacks struct {
	Events []radarHijack `json:"events"`
}

type radarHijack struct {
	ID              int64     `json:"id"`
	MinHijackTS     radarTime `json:"min_hijack_ts"`
	DurationSec     int32     `json:"duration"`
	Confidence      int16     `json:"confidence_score"`
	HijackerASN     int64     `json:"hijacker_asn"`
	HijackerCountry string    `json:"hijacker_country"`
	VictimASNs      []int64   `json:"victim_asns"`
	Prefixes        []string  `json:"prefixes"`
}

func (h radarHijack) isComplete() bool {
	return h.ID != 0 && !h.MinHijackTS.IsZero() && h.Confidence > 0 &&
		h.HijackerASN != 0 && len(h.Prefixes) > 0
}

type radarTime struct {
	time.Time
}

func (t *radarTime) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("radar time: %w", err)
	}
	for _, layout := range []string{time.RFC3339, radarTimeLayout} {
		if parsed, err := time.Parse(layout, s); err == nil {
			t.Time = parsed.UTC()
			return nil
		}
	}
	return fmt.Errorf("radar time: unrecognized format %q", s)
}

func (c *Client) FetchOutages(ctx context.Context) ([]outage.Outage, error) {
	result, err := fetch[radarOutages](ctx, c.hx, pathRadarOutages, url.Values{
		"dateRange": []string{outageDateRange},
		"limit":     []string{maxResults},
	})
	if err != nil {
		return nil, fmt.Errorf("fetch outages: %w", err)
	}
	annotations, err := httpx.Complete(
		Name, result.Annotations, radarOutage.isComplete)
	if err != nil {
		return nil, fmt.Errorf("fetch outages: %w", err)
	}
	if len(annotations) > 0 &&
		!slices.ContainsFunc(annotations, radarOutage.hasEndAndCause) {
		return nil, fmt.Errorf(
			"fetch outages: no end and cause in %d entries", len(annotations))
	}

	outages := make([]outage.Outage, 0, len(annotations))
	for _, a := range annotations {
		o := outage.Outage{
			ID:         a.ID,
			StartDate:  a.StartDate.Time,
			Locations:  a.Locations,
			ASNs:       append([]int64{}, a.ASNs...),
			Reason:     a.Outage.Cause,
			OutageType: a.Outage.Type,
		}
		if a.EndOrNull != nil {
			var end *radarTime
			if err := json.Unmarshal(a.EndOrNull, &end); err != nil {
				return nil, fmt.Errorf("fetch outages: %w", err)
			}
			if end != nil {
				o.EndDate = &end.Time
			}
		}
		outages = append(outages, o)
	}
	return outages, nil
}

func (c *Client) FetchHijacks(
	ctx context.Context,
	minConfidence int,
) (HijackBody, error) {
	result, err := fetch[radarHijacks](ctx, c.hx, pathRadarHijacks, url.Values{
		"dateRange":     []string{hijackDateRange},
		"minConfidence": []string{strconv.Itoa(minConfidence)},
		"per_page":      []string{maxResults},
		"sortBy":        []string{sortByTime},
		"sortOrder":     []string{sortNewestFirst},
	})
	if err != nil {
		return HijackBody{}, fmt.Errorf("fetch hijacks: %w", err)
	}
	hijacks, err := httpx.Complete(
		Name, result.Events, radarHijack.isComplete)
	if err != nil {
		return HijackBody{}, fmt.Errorf("fetch hijacks: %w", err)
	}

	out := HijackBody{Events: make([]HijackEvent, 0, len(hijacks))}
	for _, e := range hijacks {
		out.Events = append(out.Events, HijackEvent{
			ID:              e.ID,
			DetectedAt:      e.MinHijackTS.Time,
			StartedAt:       e.MinHijackTS.Time,
			DurationSec:     e.DurationSec,
			Confidence:      e.Confidence,
			HijackerASN:     e.HijackerASN,
			HijackerCountry: e.HijackerCountry,
			VictimASNs:      e.VictimASNs,
			Prefixes:        e.Prefixes,
		})
	}
	return out, nil
}

func fetch[T any](
	ctx context.Context,
	hx *httpx.Client,
	path string,
	query url.Values,
) (T, error) {
	var env radarEnvelope[T]
	if err := hx.GetJSON(ctx, path, query, maxAnswerBytes, &env); err != nil {
		return env.Result, err
	}
	if !env.Success {
		return env.Result, fmt.Errorf("success=false errors=%v", env.Errors)
	}
	return env.Result, nil
}
