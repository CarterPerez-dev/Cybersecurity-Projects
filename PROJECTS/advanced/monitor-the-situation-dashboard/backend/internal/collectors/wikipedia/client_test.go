/*
©AngelaMos | 2026
client_test.go

Tests for the Wikipedia client, against a local server with recorded answers

Tests:
  Fetch asks for the template with the news and returns its HTML and revision
  FetchEditTime returns when a revision was edited
  An answer without that time is an error, whatever else is in it

Connects to:
  client.go - the code under test
*/

package wikipedia_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
)

func TestClient_FetchDecodesITNResponse(t *testing.T) {
	body, err := os.ReadFile("testdata/itn_response.json")
	require.NoError(t, err)

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/w/api.php", r.URL.Path)
			require.Equal(t, url.Values{
				"action": {"parse"},
				"page":   {"Template:In_the_news"},
				"prop":   {"text|revid"},
				"format": {"json"},
			}, r.URL.Query())
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}),
	)
	defer srv.Close()

	c := wikipedia.NewClient(wikipedia.ClientConfig{BaseURL: srv.URL})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := c.Fetch(ctx)
	require.NoError(t, err)
	require.NotZero(t, resp.RevID)
	require.NotEmpty(t, resp.HTML)
}

func fetchEditTime(t *testing.T, answer string) (time.Time, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/w/api.php", r.URL.Path)
			require.Equal(t, url.Values{
				"action":        {"query"},
				"revids":        {"1393386587"},
				"prop":          {"revisions"},
				"rvprop":        {"timestamp"},
				"format":        {"json"},
				"formatversion": {"2"},
			}, r.URL.Query())
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	return wikipedia.NewClient(wikipedia.ClientConfig{BaseURL: srv.URL}).
		FetchEditTime(t.Context(), 1393386587)
}

func TestClient_ReadsWhenARevisionWasEdited(t *testing.T) {
	recorded, err := os.ReadFile("testdata/revision_december.json")
	require.NoError(t, err)
	editedAt, err := fetchEditTime(t, string(recorded))
	require.NoError(t, err)
	require.Equal(t,
		time.Date(2026, 12, 26, 13, 42, 13, 0, time.UTC), editedAt)

	for _, answer := range []string{
		`{"error":{"code":"ratelimited","info":"Slow down."}}`,
		`{"batchcomplete":true,"query":{"badrevids":{"1393386587":{
			"revid":1393386587,"missing":true}}}}`,
		`{"batchcomplete":true,"query":{"pages":[{"pageid":482256}]}}`,
		strings.Replace(string(recorded), "timestamp", "renamed", 1),
	} {
		_, err := fetchEditTime(t, answer)
		require.ErrorContains(t, err, "revision 1393386587: no time", answer)
	}
}
