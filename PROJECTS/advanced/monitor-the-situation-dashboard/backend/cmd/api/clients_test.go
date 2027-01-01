/*
©AngelaMos | 2026
clients_test.go

Test for the pace at which the backend asks its providers

A counter takes the place of the network and answers at once. The test runs in
synctest bubbles, so nobody waits for the pauses.

Tests:
  A client goes on after the requests that it may send at once, with pauses

Connects to:
  client.go - those of all feeds and lookups are under test
  limiter.go - makes them wait
  feeds_test.go - has the address of a scanner
*/

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/swpc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/greynoise"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/isc"
)

type counter struct {
	requests int
}

func (c *counter) RoundTrip(r *http.Request) (*http.Response, error) {
	c.requests++
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("{}")),
		Request:    r,
	}, nil
}

type request func(ctx context.Context)

func fetching[T any](fetch func(context.Context) (T, error)) request {
	return func(ctx context.Context) { _, _ = fetch(ctx) }
}

func lookingUp[T any](
	lookup func(context.Context, string) (T, error),
) request {
	return func(ctx context.Context) { _, _ = lookup(ctx, scanner) }
}

func requestsOfAllClients() map[string]request {
	nvd := cve.NewNVDClient(cve.NVDClientConfig{})
	epss := cve.NewEPSSClient(cve.EPSSClientConfig{})
	outages := ioda.NewClient(ioda.ClientConfig{})
	station := iss.NewClient(iss.ClientConfig{})
	return map[string]request{
		"abuseipdb": lookingUp(
			abuseipdb.NewClient(abuseipdb.ClientConfig{}).Lookup),
		"cfradar": fetching(
			cfradar.NewClient(cfradar.ClientConfig{}).FetchOutages),
		"dshield": fetching(
			dshield.NewClient(dshield.ClientConfig{}).FetchAll),
		"epss": func(ctx context.Context) {
			_, _ = epss.LookupBatch(ctx, []string{"CVE-2026-0001"})
		},
		"gdelt": fetching(
			gdelt.NewClient(gdelt.ClientConfig{}).NewestFile),
		"greynoise": lookingUp(
			greynoise.NewClient(greynoise.ClientConfig{}).Lookup),
		"ioda": func(ctx context.Context) {
			_, _ = outages.FetchDrops(ctx, time.Now(), time.Now(), 0)
		},
		"isc":          lookingUp(isc.NewClient(isc.ClientConfig{}).Lookup),
		"iss orbit":    fetching(station.FetchTLE),
		"iss position": fetching(station.FetchPosition),
		"kev": fetching(
			kev.NewClient(kev.ClientConfig{}).FetchCatalog),
		"nvd": func(ctx context.Context) {
			_, _ = nvd.Fetch(ctx, time.Now(), time.Now())
		},
		"ransomware": fetching(
			ransomware.NewClient(ransomware.ClientConfig{}).FetchRecent),
		"swpc": fetching(swpc.NewClient(swpc.ClientConfig{}).FetchKp),
		"usgs": fetching(usgs.NewClient(usgs.ClientConfig{}).Fetch),
		"wikipedia": fetching(
			wikipedia.NewClient(wikipedia.ClientConfig{}).Fetch),
	}
}

func TestClients_GoOnWithPausesAfterTheirFirstRequests(t *testing.T) {
	const more = 20
	for name, send := range requestsOfAllClients() {
		t.Run(name, func(t *testing.T) {
			provider := &counter{}
			network := http.DefaultTransport
			http.DefaultTransport = provider
			defer func() { http.DefaultTransport = network }()
			synctest.Test(t, func(t *testing.T) {
				forADay, cancel := context.WithTimeout(
					t.Context(), 24*time.Hour)
				defer cancel()
				for range more {
					send(forADay)
				}

				before, began := provider.requests, time.Now()
				for range more {
					send(forADay)
				}
				require.GreaterOrEqual(t, provider.requests-before, more)
				require.Greater(t, time.Since(began), time.Second)
			})
		})
	}
}
