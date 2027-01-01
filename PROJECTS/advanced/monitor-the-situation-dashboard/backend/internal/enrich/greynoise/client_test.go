/*
©AngelaMos | 2026
client_test.go

Tests for the GreyNoise client, against a local server

Tests:
  The request has the key and the address, and the answer is read
  A scanner that GreyNoise calls unknown has no name
  A 404 means that the address is unknown, and a refused key does not
  A lookup gives up soon while the server only answers with a 503

Connects to:
  client.go - the code under test
*/

package greynoise_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/greynoise"
)

func TestClient_LookupDecodesVerdict(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/v3/community/8.8.8.8", r.URL.Path)
			require.Equal(t, "test-key", r.Header.Get("key"))
			body, err := os.ReadFile("testdata/ip_lookup.json")
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}),
	)
	defer srv.Close()

	c := greynoise.NewClient(
		greynoise.ClientConfig{BaseURL: srv.URL, APIKey: "test-key"},
	)
	v, err := c.Lookup(context.Background(), "8.8.8.8")
	require.NoError(t, err)
	require.Equal(t, "8.8.8.8", v.IP)
	require.True(t, v.Riot)
	require.Equal(t, "benign", v.Classification)
	require.Equal(t, "Google Public DNS", v.Name)
}

func TestClient_AScannerWhoseNameNobodyKnowsHasNone(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"ip":"192.0.2.1","noise":true,"riot":false,
				"classification":"malicious","name":"unknown",
				"last_seen":"2026-12-26","message":"Success"}`))
		}),
	)
	defer srv.Close()

	v, err := greynoise.NewClient(greynoise.ClientConfig{BaseURL: srv.URL}).
		Lookup(t.Context(), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, "malicious", v.Classification)
	require.Empty(t, v.Name)
}

func TestClient_TellsAnUnknownAddressFromARefusedKey(t *testing.T) {
	for status, isUnknown := range map[int]bool{
		http.StatusNotFound:     true,
		http.StatusUnauthorized: false,
	} {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}),
		)
		defer srv.Close()

		_, err := greynoise.NewClient(
			greynoise.ClientConfig{BaseURL: srv.URL, APIKey: "k"},
		).Lookup(t.Context(), "10.0.0.1")
		require.Error(t, err)
		require.Equal(t,
			isUnknown, errors.Is(err, greynoise.ErrUnknownIP), status)
	}
}

func TestClient_LookupGivesUpSoonWhileTheServiceIsDown(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	)
	defer srv.Close()

	c := greynoise.NewClient(
		greynoise.ClientConfig{BaseURL: srv.URL, APIKey: "k"},
	)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := c.Lookup(ctx, "10.0.0.1")
	require.ErrorContains(t, err, "upstream 503")
}
