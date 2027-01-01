/*
©AngelaMos | 2026
client.go

Client that asks the SANS Internet Storm Center for the country of an address

The center also runs DShield and needs no key. Lookup returns the country in
which the network of the address is registered, and the machine itself can be in
another one. A request that fails is repeated for two seconds at most.

Key exports:
  Client, NewClient, ClientConfig - Sends the requests
  ErrUnknownIP - Error for an address that no network announces

Connects to:
  cached.go - keeps the answers for a week
  main.go - asks for scan sources whose country AbuseIPDB did not tell
  client.go (httpx) - limits and repeats the requests
*/

package isc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultISCBaseURL    = "https://isc.sans.edu"
	pathIP               = "/api/ip/"
	defaultISCRate       = 2 * time.Second
	defaultISCBudget     = 3
	defaultISCBreakerWin = 5 * time.Minute
	defaultISCRequestTO  = 10 * time.Second

	defaultISCMaxRetry = 2 * time.Second
	maxAnswerBytes     = 64 << 10

	countryOfNobody = "XX"
)

var ErrUnknownIP = errors.New("isc: unknown ip")

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultISCBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "isc",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultISCRate),
			Burst:                    1,
			ConsecutiveFailureBudget: defaultISCBudget,
			BreakerTimeout:           defaultISCBreakerWin,
			RequestTimeout:           defaultISCRequestTO,
			MaxRetryElapsed:          defaultISCMaxRetry,
		}),
	}
}

func (c *Client) Lookup(ctx context.Context, ip string) (string, error) {
	var answer struct {
		IP struct {
			Country string `json:"ascountry"`
		} `json:"ip"`
	}
	if err := c.hx.GetJSON(
		ctx, pathIP+url.PathEscape(ip)+"?json", nil, maxAnswerBytes, &answer,
	); err != nil {
		return "", fmt.Errorf("isc lookup %s: %w", ip, err)
	}
	switch answer.IP.Country {
	case "":
		return "", fmt.Errorf("isc lookup %s: no country in the answer", ip)
	case countryOfNobody:
		return "", ErrUnknownIP
	}
	return answer.IP.Country, nil
}
