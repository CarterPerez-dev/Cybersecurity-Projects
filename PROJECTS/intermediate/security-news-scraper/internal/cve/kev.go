// ©AngelaMos | 2026
// kev.go

package cve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

const (
	KEVEndpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	kevRansomwareKnown = "Known"

	headerETag            = "ETag"
	headerLastModified    = "Last-Modified"
	headerIfNoneMatch     = "If-None-Match"
	headerIfModifiedSince = "If-Modified-Since"
)

type KEVEntry struct {
	DateAdded  string
	Ransomware bool
}

type KEVCatalog struct {
	Version  string
	Released string
	Entries  map[string]KEVEntry
}

func (c KEVCatalog) Lookup(cveID string) (KEVEntry, bool) {
	e, ok := c.Entries[cveID]
	return e, ok
}

type KEVClient struct {
	http       *http.Client
	baseURL    string
	last       KEVCatalog
	validators http.Header
}

func NewKEVClient(client *http.Client, baseURL string) *KEVClient {
	return &KEVClient{http: client, baseURL: baseURL}
}

func (c *KEVClient) Fetch(ctx context.Context) (KEVCatalog, error) {
	var raw kevRaw
	header, err := getJSON(ctx, c.http, c.baseURL, c.validators, &raw)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) && se.code == http.StatusNotModified && c.last.Entries != nil {
			return c.last, nil
		}
		return KEVCatalog{}, err
	}
	entries := make(map[string]KEVEntry, len(raw.Vulnerabilities))
	for _, v := range raw.Vulnerabilities {
		if v.CveID == "" {
			continue
		}
		entries[v.CveID] = KEVEntry{
			DateAdded:  v.DateAdded,
			Ransomware: v.KnownRansomwareCampaignUse == kevRansomwareKnown,
		}
	}
	if len(entries) == 0 {
		return KEVCatalog{}, fmt.Errorf("cve: %s lists no vulnerabilities", c.baseURL)
	}
	c.last = KEVCatalog{Version: raw.CatalogVersion, Released: raw.DateReleased, Entries: entries}
	c.validators = conditional(header)
	return c.last, nil
}

func conditional(response http.Header) http.Header {
	request := http.Header{}
	if etag := response.Get(headerETag); etag != "" {
		request.Set(headerIfNoneMatch, etag)
	}
	if modified := response.Get(headerLastModified); modified != "" {
		request.Set(headerIfModifiedSince, modified)
	}
	return request
}

type kevRaw struct {
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Vulnerabilities []struct {
		CveID                      string `json:"cveID"`
		DateAdded                  string `json:"dateAdded"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}
