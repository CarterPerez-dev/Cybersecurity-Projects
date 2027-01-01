/*
©AngelaMos | 2026
client_test.go

Tests for the client of the Internet Storm Center, against a local server

Tests:
  The country of the network is returned
  An address without a network is unknown
  An answer without a country is an error, but not ErrUnknownIP
  A lookup gives up soon while the server only answers with a 503

Connects to:
  client.go - the code under test
*/

package isc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/isc"
)

const (
	routed = `{"ip":{"number":"13.94.254.200","count":null,"attacks":null,
		"as":8075,"asname":"MICROSOFT-CORP-MSN-AS-BLOCK","ascountry":"US",
		"assize":52796416,"network":"13.64.0.0\/11","cloud":"azure"}}`
	notRouted = `{"ip":{"number":"192.0.2.1","count":null,"attacks":null,
		"as":0,"asname":"not routed","ascountry":"XX",
		"assize":0,"network":""}}`
)

func lookup(t *testing.T, status int, answer string) (string, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/api/ip/13.94.254.200?json", r.URL.RequestURI())
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	return isc.NewClient(isc.ClientConfig{BaseURL: srv.URL}).
		Lookup(ctx, "13.94.254.200")
}

func TestClient_ReturnsTheCountryOfTheNetwork(t *testing.T) {
	country, err := lookup(t, http.StatusOK, routed)
	require.NoError(t, err)
	require.Equal(t, "US", country)
}

func TestClient_AnAddressWithoutANetworkIsUnknown(t *testing.T) {
	_, err := lookup(t, http.StatusOK, notRouted)
	require.ErrorIs(t, err, isc.ErrUnknownIP)
}

func TestClient_AnswersWithoutACountryAreNoAnswer(t *testing.T) {
	for _, answer := range []string{
		`{}`, `[]`, `<!DOCTYPE html>`, `{"ip":{"number":"13.94.254.200"}}`,
	} {
		_, err := lookup(t, http.StatusOK, answer)
		require.Error(t, err, answer)
		require.NotErrorIs(t, err, isc.ErrUnknownIP, answer)
	}
}

func TestClient_GivesUpSoonWhileTheServiceIsDown(t *testing.T) {
	_, err := lookup(t, http.StatusServiceUnavailable, "")
	require.ErrorContains(t, err, "upstream 503")
}
