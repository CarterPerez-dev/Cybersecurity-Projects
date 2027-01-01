/*
©AngelaMos | 2026
client.go

Client for the box with the news on the main page of Wikipedia

Fetch returns the HTML of Template:In_the_news and the number of its revision.
The answer does not say how old that is, so FetchEditTime asks in a second
request when the revision was edited.

Key exports:
  Client, NewClient, ClientConfig - Sends the requests

Connects to:
  collector.go - calls both methods through Fetcher
  parser.go - DecodeResponse() reads the answer, Response is the result
  client.go (httpx) - limits and repeats the requests
*/

package wikipedia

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
	defaultWikiBaseURL = "https://en.wikipedia.org"
	pathAPI            = "/w/api.php"
	defaultWikiRate    = 200 * time.Millisecond
	defaultWikiBurst   = 5
	defaultWikiBudget  = 5
	defaultWikiBreaker = 60 * time.Second
	maxPageBytes       = 4 << 20
)

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultWikiBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "wikipedia",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultWikiRate),
			Burst:                    defaultWikiBurst,
			ConsecutiveFailureBudget: defaultWikiBudget,
			BreakerTimeout:           defaultWikiBreaker,
		}),
	}
}

func (c *Client) Fetch(ctx context.Context) (Response, error) {
	q := url.Values{}
	q.Set("action", "parse")
	q.Set("page", "Template:In_the_news")
	q.Set("prop", "text|revid")
	q.Set("format", "json")

	body, err := c.hx.GetBytes(ctx, pathAPI, q, maxPageBytes)
	if err != nil {
		return Response{}, fmt.Errorf("fetch wikipedia ITN: %w", err)
	}
	return DecodeResponse(body)
}

func (c *Client) FetchEditTime(
	ctx context.Context,
	revID int64,
) (time.Time, error) {
	q := url.Values{}
	q.Set("action", "query")
	q.Set("revids", strconv.FormatInt(revID, 10))
	q.Set("prop", "revisions")
	q.Set("rvprop", "timestamp")
	q.Set("format", "json")
	q.Set("formatversion", "2")

	var answer struct {
		Query struct {
			Pages []struct {
				Revisions []struct {
					Timestamp time.Time `json:"timestamp"`
				} `json:"revisions"`
			} `json:"pages"`
		} `json:"query"`
	}
	if err := c.hx.GetJSON(
		ctx, pathAPI, q, maxPageBytes, &answer,
	); err != nil {
		return time.Time{}, fmt.Errorf("wiki revision %d: %w", revID, err)
	}
	for _, page := range answer.Query.Pages {
		for _, revision := range page.Revisions {
			if !revision.Timestamp.IsZero() {
				return revision.Timestamp, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("wiki revision %d: no time", revID)
}
