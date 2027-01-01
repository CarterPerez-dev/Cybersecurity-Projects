// ©AngelaMos | 2026
// client.go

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

	// A collector looks up one address after the other, and what it still has
	// to announce waits for that.
	defaultISCMaxRetry = 2 * time.Second

	// The country of an address that no network announces.
	countryOfNobody = "XX"
)

var ErrUnknownIP = errors.New("isc: unknown ip")

type ClientConfig struct {
	BaseURL string
}

// Client looks up addresses at the SANS Internet Storm Center, which also runs
// DShield.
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

// Lookup returns the country in which the network of an address is registered.
// The machine itself can be in another one.
func (c *Client) Lookup(ctx context.Context, ip string) (string, error) {
	var answer struct {
		IP struct {
			Country string `json:"ascountry"`
		} `json:"ip"`
	}
	if err := c.hx.GetJSON(
		ctx, pathIP+url.PathEscape(ip)+"?json", nil, &answer,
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
