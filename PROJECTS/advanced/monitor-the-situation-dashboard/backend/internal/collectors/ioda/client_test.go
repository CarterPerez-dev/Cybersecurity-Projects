// ©AngelaMos | 2026
// client_test.go

package ioda_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
)

var (
	windowStart = time.Unix(1795973700, 0)
	windowEnd   = time.Unix(1798306500, 0)
)

func answering(
	t *testing.T,
	answer []byte,
) (client *ioda.Client, asked *url.URL) {
	t.Helper()
	asked = &url.URL{}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*asked = *r.URL
			_, _ = w.Write(answer)
		}),
	)
	t.Cleanup(srv.Close)
	return ioda.NewClient(ioda.ClientConfig{BaseURL: srv.URL}), asked
}

// IODA reserves the rights to its data. So the recorded answers have the form of
// 2026-12-26, but the countries and numbers are invented.
func recorded(t *testing.T, name string) []byte {
	t.Helper()
	answer, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return answer
}

func TestClient_ReadsTheDropsOfAllCountries(t *testing.T) {
	client, asked := answering(t, recorded(t, "events.json"))
	drops, err := client.FetchDrops(
		t.Context(), windowStart, windowEnd, 58*24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, []ioda.Drop{
		{
			Country: "XA",
			Start:   time.Date(2026, 12, 26, 5, 30, 0, 0, time.UTC),
			End:     windowEnd.UTC(),
		},
		{
			Country: "XB",
			Start:   time.Date(2026, 12, 26, 7, 30, 0, 0, time.UTC),
			End:     time.Date(2026, 12, 26, 8, 40, 0, 0, time.UTC),
		},
	}, drops)

	require.Equal(t, "/v2/outages/events", asked.Path)
	require.Equal(t, url.Values{
		"entityType":   {"country"},
		"datasource":   {"ping-slash24"},
		"from":         {"1795973700"},
		"until":        {"1798306500"},
		"extendWindow": {"5011200"},
		"format":       {"ioda"},
		"limit":        {"5000"},
	}, asked.Query())
}

func TestClient_ReadsEachSignal(t *testing.T) {
	start := time.Date(2026, 12, 26, 7, 30, 0, 0, time.UTC)
	after := func(minutes int, value float64) ioda.Reading {
		at := start.Add(time.Duration(minutes) * time.Minute)
		return ioda.Reading{At: at, Value: value}
	}
	for file, tc := range map[string]struct {
		signal     ioda.Signal
		datasource string
		readings   []ioda.Reading
	}{
		"signal.json": {
			ioda.Pings, "ping-slash24", []ioda.Reading{
				after(0, 600), after(10, 410.5), after(150, 402), after(160, 930),
			},
		},
		"searches.json": {
			ioda.Searches, "gtr", []ioda.Reading{
				after(0, 2.5e9), after(30, 1.3e9), after(90, 1200000001),
			},
		},
		"routes.json": {
			ioda.Routes, "bgp", []ioda.Reading{
				after(0, 4800), after(5, 4020), after(15, 4796),
			},
		},
	} {
		client, asked := answering(t, recorded(t, file))
		readings, err := client.FetchReadings(
			t.Context(), tc.signal, "XB", start, start.Add(170*time.Minute))
		require.NoError(t, err, file)
		require.Equal(t, tc.readings, readings, file)

		require.Equal(t, "/v2/signals/raw/country/XB", asked.Path, file)
		require.Equal(t, url.Values{
			"datasource": {tc.datasource},
			"from":       {"1798270200"},
			"until":      {"1798280400"},
		}, asked.Query(), file)
	}
}

func TestClient_ACountryCanLackASignal(t *testing.T) {
	client, _ := answering(t, []byte(`{"error": null, "data": [[]]}`))
	readings, err := client.FetchReadings(
		t.Context(), ioda.Searches, "KP", windowStart, windowEnd)
	require.NoError(t, err)
	require.Empty(t, readings)
}

func TestClient_AQuietMonthHasNoDrops(t *testing.T) {
	client, _ := answering(t, []byte(`{"error": null, "data": []}`))
	drops, err := client.FetchDrops(t.Context(), windowStart, windowEnd, 0)
	require.NoError(t, err)
	require.Empty(t, drops)
}

func TestClient_AnAnswerWithoutDataIsAnError(t *testing.T) {
	const noError = `"error": null, "data"`
	for name, answer := range map[string]string{
		"error with status 200": `{"error": "database is down", "data": null}`,
		"another format":        `{"events": []}`,
		"web page":              `<!DOCTYPE html>`,
		"no country":            `{` + noError + `: [{"from": 1, "until": 2}]}`,
		"no time": `{` + noError + `: [
			{"entity": {"code": "XA"}}]}`,
		"end before the start": `{` + noError + `: [
			{"entity": {"code": "XA"}, "from": 2, "until": 1}]}`,
	} {
		client, _ := answering(t, []byte(answer))
		_, err := client.FetchDrops(t.Context(), windowStart, windowEnd, 0)
		require.Error(t, err, name)
	}
	client, _ := answering(t, []byte(`{"error": "database is down"}`))
	_, err := client.FetchReadings(
		t.Context(), ioda.Pings, "XB", windowStart, windowEnd)
	require.ErrorContains(t, err, "database is down")
}
