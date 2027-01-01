/*
©AngelaMos | 2026
client.go

Client for the scan statistics of DShield

FetchAll asks for three lists, one after the other: the most targeted ports of
the day before, the totals of that day, and the addresses that scanned the most
targets in the last 30 days. Addresses that were last seen before that day are
left out, the others get the field names of the dashboard. If a list is empty or
lacks a field that the page needs, FetchAll fails.

Key exports:
  Client, NewClient, ClientConfig - Fetches ten ports and addresses by default
  SnapshotPayload - One of the lists as JSON, with its kind
  KindTopPorts, KindTopIPs, KindDailySummary - The kinds, and keys of the event

Connects to:
  collector.go - calls FetchAll() through Fetcher
  types.go - says which fields an entry needs
  client.go (httpx) - limits and repeats the requests
*/

package dshield

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	KindTopPorts     = "topports"
	KindTopIPs       = "topips"
	KindDailySummary = "dailysummary"

	defaultTopN          = 10
	defaultDShieldRate   = 2 * time.Second
	defaultDShieldBudget = 5
	defaultBreakerWindow = 60 * time.Second
	maxListBytes         = 1 << 20
)

type ClientConfig struct {
	BaseURL string
	TopN    int
}

type Client struct {
	hx   *httpx.Client
	topN int
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://isc.sans.edu"
	}
	if cfg.TopN <= 0 {
		cfg.TopN = defaultTopN
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "dshield",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultDShieldRate),
			Burst:                    1,
			ConsecutiveFailureBudget: defaultDShieldBudget,
			BreakerTimeout:           defaultBreakerWindow,
		}),
		topN: cfg.TopN,
	}
}

type SnapshotPayload struct {
	Kind    string
	Payload json.RawMessage
}

func (c *Client) FetchAll(ctx context.Context) ([]SnapshotPayload, error) {
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)

	endpoints := []struct {
		Kind string
		Path string
		Read func(json.RawMessage) (json.RawMessage, error)
	}{
		{
			KindTopPorts,
			fmt.Sprintf("/api/topports/records/%d/%s?json", c.topN, yesterday),
			checked[topPort],
		},
		{
			KindTopIPs,
			fmt.Sprintf("/api/sources/attacks/%d/%s?json", c.topN, yesterday),
			func(raw json.RawMessage) (json.RawMessage, error) {
				return sourcesSeenSince(yesterday, raw)
			},
		},
		{
			KindDailySummary,
			fmt.Sprintf("/api/dailysummary/%[1]s/%[1]s?json", yesterday),
			checked[dailySummary],
		},
	}

	out := make([]SnapshotPayload, 0, len(endpoints))
	for _, ep := range endpoints {
		var raw json.RawMessage
		err := c.hx.GetJSON(ctx, ep.Path, nil, maxListBytes, &raw)
		if err == nil {
			raw, err = ep.Read(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("dshield %s: %w", ep.Kind, err)
		}
		out = append(out, SnapshotPayload{Kind: ep.Kind, Payload: raw})
	}
	return out, nil
}

func checked[T interface{ isComplete() bool }](
	raw json.RawMessage,
) (json.RawMessage, error) {
	entry := firstEntry(raw)
	if entry == nil {
		return nil, fmt.Errorf("no entries in %.200s", raw)
	}
	var first T
	if err := json.Unmarshal(entry, &first); err != nil {
		return nil, err
	}
	if !first.isComplete() {
		return nil, fmt.Errorf("incomplete entry %.200s", entry)
	}
	return raw, nil
}

func firstEntry(raw json.RawMessage) json.RawMessage {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		return list[0]
	}
	var numbered map[string]json.RawMessage
	if json.Unmarshal(raw, &numbered) != nil {
		return nil
	}
	return numbered["0"]
}

func sourcesSeenSince(
	day string,
	raw json.RawMessage,
) (json.RawMessage, error) {
	var listed []struct {
		IP       string `json:"ip"`
		Reports  int    `json:"count"`
		Targets  int    `json:"attacks"`
		LastSeen string `json:"lastseen"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		return nil, err
	}
	sources := []RawSource{}
	for _, s := range listed {
		if s.IP == "" || s.Reports == 0 || s.Targets == 0 || s.LastSeen < day {
			continue
		}
		sources = append(sources, RawSource{
			Rank:    len(sources) + 1,
			Source:  s.IP,
			Reports: s.Reports,
			Targets: s.Targets,
		})
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("no source seen since %s", day)
	}
	return json.Marshal(sources)
}
