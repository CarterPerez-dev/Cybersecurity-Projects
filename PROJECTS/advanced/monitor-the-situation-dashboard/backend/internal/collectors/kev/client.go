/*
©AngelaMos | 2026
client.go

Client for KEV, the catalog of CISA with the CVEs that are being exploited

FetchCatalog downloads the whole catalog. An entry without an ID, a vendor, a
product or a readable date is left out. If no entry is left, or the catalog had
none, that is an error.

Key exports:
  Client, NewClient, ClientConfig - Fetches the catalog
  Catalog - The entries, and when CISA released them
  Vulnerability - An entry, and the payload of its event

Connects to:
  collector.go - calls FetchCatalog() through Fetcher
  client.go (httpx) - limits and repeats the requests
  complete.go (httpx) - Complete() leaves out the incomplete entries
*/

package kev

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultKEVURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultKEVRate       = time.Second
	defaultKEVBudget     = 5
	defaultKEVBreakerWin = 60 * time.Second
	maxCatalogBytes      = 16 << 20
)

type ClientConfig struct {
	URL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.URL == "" {
		cfg.URL = defaultKEVURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "kev",
			BaseURL:                  cfg.URL,
			Rate:                     rate.Every(defaultKEVRate),
			Burst:                    1,
			ConsecutiveFailureBudget: defaultKEVBudget,
			BreakerTimeout:           defaultKEVBreakerWin,
		}),
	}
}

type Catalog struct {
	Title           string          `json:"title"`
	CatalogVersion  string          `json:"catalogVersion"`
	DateReleased    time.Time       `json:"dateReleased"`
	Count           int             `json:"count"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

type Vulnerability struct {
	CveID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
}

func (c *Client) FetchCatalog(ctx context.Context) (Catalog, error) {
	var cat Catalog
	if err := c.hx.GetJSON(ctx, "", nil, maxCatalogBytes, &cat); err != nil {
		return Catalog{}, fmt.Errorf("fetch kev catalog: %w", err)
	}
	if len(cat.Vulnerabilities) == 0 {
		return Catalog{}, errors.New("kev catalog has no entries")
	}
	complete, err := httpx.Complete(
		Name, cat.Vulnerabilities, Vulnerability.isComplete)
	if err != nil {
		return Catalog{}, fmt.Errorf("kev catalog: %w", err)
	}
	cat.Vulnerabilities = complete
	return cat, nil
}

func (v Vulnerability) isComplete() bool {
	_, err := time.Parse(dateLayout, v.DateAdded)
	return err == nil && v.CveID != "" && v.VendorProject != "" &&
		v.Product != ""
}
