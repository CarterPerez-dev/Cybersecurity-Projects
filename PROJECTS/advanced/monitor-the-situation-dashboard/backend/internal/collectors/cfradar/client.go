// ©AngelaMos | 2026
// client.go

package cfradar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/time/rate"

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

	// Cloudflare does not say whether a range selects outages by their start.
	// So it has to reach back to the start of those that are not over yet.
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

type OutageResultBody struct {
	Annotations []OutageAnnotation
}

// OutageAnnotation is an outage as the dashboard stores, streams and matches
// it in alert rules. Radar names the same fields differently.
type OutageAnnotation struct {
	ID         string     `json:"id"`
	StartDate  time.Time  `json:"startDate"`
	EndDate    *time.Time `json:"endDate"`
	Locations  []string   `json:"locations"`
	ASNs       []int64    `json:"asns"`
	Reason     string     `json:"reason"`
	OutageType string     `json:"outageType"`
}

type HijackBody struct {
	Events []HijackEvent
}

// HijackEvent is a hijack as the dashboard stores, streams and matches it in
// alert rules. Radar names the same fields differently.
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
	Annotations []struct {
		ID        string     `json:"id"`
		StartDate radarTime  `json:"startDate"`
		EndDate   *radarTime `json:"endDate"`
		Locations []string   `json:"locations"`
		ASNs      []int64    `json:"asns"`
		Outage    struct {
			Cause string `json:"outageCause"`
			Type  string `json:"outageType"`
		} `json:"outage"`
	} `json:"annotations"`
}

type radarHijacks struct {
	Events []struct {
		ID              int64     `json:"id"`
		MinHijackTS     radarTime `json:"min_hijack_ts"`
		DurationSec     int32     `json:"duration"`
		Confidence      int16     `json:"confidence_score"`
		HijackerASN     int64     `json:"hijacker_asn"`
		HijackerCountry string    `json:"hijacker_country"`
		VictimASNs      []int64   `json:"victim_asns"`
		Prefixes        []string  `json:"prefixes"`
	} `json:"events"`
}

// radarTime reads both formats Radar uses: RFC 3339 for outages, and UTC
// without a zone for hijacks.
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

func (c *Client) FetchOutages(ctx context.Context) (OutageResultBody, error) {
	result, err := fetch[radarOutages](ctx, c.hx, pathRadarOutages, url.Values{
		"dateRange": []string{outageDateRange},
		"limit":     []string{maxResults},
	})
	if err != nil {
		return OutageResultBody{}, fmt.Errorf("fetch outages: %w", err)
	}

	out := OutageResultBody{
		Annotations: make([]OutageAnnotation, 0, len(result.Annotations)),
	}
	for _, a := range result.Annotations {
		annotation := OutageAnnotation{
			ID:         a.ID,
			StartDate:  a.StartDate.Time,
			Locations:  a.Locations,
			ASNs:       a.ASNs,
			Reason:     a.Outage.Cause,
			OutageType: a.Outage.Type,
		}
		if a.EndDate != nil {
			annotation.EndDate = &a.EndDate.Time
		}
		out.Annotations = append(out.Annotations, annotation)
	}
	return out, nil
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

	out := HijackBody{Events: make([]HijackEvent, 0, len(result.Events))}
	for _, e := range result.Events {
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
	if err := hx.GetJSON(ctx, path, query, &env); err != nil {
		return env.Result, err
	}
	if !env.Success {
		return env.Result, fmt.Errorf("success=false errors=%v", env.Errors)
	}
	return env.Result, nil
}
