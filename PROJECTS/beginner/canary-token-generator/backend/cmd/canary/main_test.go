/*
©AngelaMos | 2026
main_test.go

Tests that startGeoIP really starts the downloads

offline takes the place of http.DefaultTransport. It keeps every request and
lets it fail, so nothing is downloaded.

Tests:
  Without an account the first request goes to DB-IP
  With a MaxMind account it goes to MaxMind and carries the credentials

Connects to:
  main.go - the code under test
  config.go - GeoIPConfig has the account
*/

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
)

type offline struct{ requests []*http.Request }

func (o *offline) RoundTrip(req *http.Request) (*http.Response, error) {
	o.requests = append(o.requests, req)
	return nil, errors.New("network is unreachable")
}

func firstDownload(t *testing.T, cfg config.GeoIPConfig) *http.Request {
	t.Helper()
	network, before := &offline{}, http.DefaultTransport
	http.DefaultTransport = network
	t.Cleanup(func() { http.DefaultTransport = before })
	cfg.Dir = t.TempDir()

	synctest.Test(t, func(t *testing.T) {
		var background sync.WaitGroup
		ctx, stop := context.WithCancel(t.Context())
		_, closeGeo := startGeoIP(
			ctx,
			&config.Config{GeoIP: cfg},
			slog.New(slog.DiscardHandler),
			&background,
		)
		synctest.Wait()
		stop()
		background.Wait()
		closeGeo()
	})
	require.NotEmpty(t, network.requests, "nothing was downloaded")
	return network.requests[0]
}

func TestStartGeoIP_GetsTheDatabasesWithoutAnyAccount(t *testing.T) {
	require.Equal(
		t,
		"download.db-ip.com",
		firstDownload(t, config.GeoIPConfig{}).URL.Host,
	)
}

func TestStartGeoIP_UsesTheConfiguredMaxMindAccount(t *testing.T) {
	req := firstDownload(t, config.GeoIPConfig{
		MaxMindAccountID: "1234", MaxMindLicenseKey: "k_e=y",
	})

	require.Equal(t, "download.maxmind.com", req.URL.Host)
	accountID, licenseKey, _ := req.BasicAuth()
	require.Equal(t, "1234", accountID)
	require.Equal(t, "k_e=y", licenseKey)
}
