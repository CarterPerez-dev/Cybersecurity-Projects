/*
©AngelaMos | 2026
client_test.go

Tests for the USGS client, against a local server with recorded feeds

Most of them change something in a feed of December 2026 with three quakes, to
see whether the client leaves out one quake, refuses the feed or goes on.

Tests:
  The quakes of two recorded feeds are read, each with all of its IDs
  A feed without quakes, or without a field that the page needs, is an error
  A quake without a magnitude or a depth is left out
  A quake without a place or without a list of IDs is kept
  AllIDs always has the ID of the quake itself

Connects to:
  client.go - the code under test
*/

package usgs_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
)

func fetch(t *testing.T, answer []byte) (usgs.Feed, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/geo+json")
			_, _ = w.Write(answer)
		}),
	)
	defer srv.Close()
	return usgs.NewClient(usgs.ClientConfig{BaseURL: srv.URL}).
		Fetch(t.Context())
}

func TestClient_FetchDecodesFeatures(t *testing.T) {
	for name, want := range map[string]struct {
		id    string
		place string
		mag   float64
		at    time.Time
		lon   float64
		ids   []string
	}{
		"2_5_day.geojson": {
			"us7000shr9", "18 km NNW of Jal, New Mexico", 2.8,
			time.Date(2026, 5, 2, 7, 34, 21, 749e6, time.UTC), -103.2923,
			[]string{"us7000shr9"},
		},
		"2_5_day_december.geojson": {
			"aka2026zmlkgb", "37 km E of Yakutat, Alaska", 4,
			time.Date(2026, 12, 25, 15, 46, 36, 805e6, time.UTC), -139.073,
			[]string{"us7000u8i9", "aka2026zmlkgb"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			answer, err := os.ReadFile("testdata/" + name)
			require.NoError(t, err)
			feed, err := fetch(t, answer)
			require.NoError(t, err)
			require.Len(t, feed.Features, 3)
			for _, f := range feed.Features {
				require.Contains(t, f.AllIDs(), f.ID)
				if f.ID != want.id {
					continue
				}
				require.Equal(t, want.place, f.Properties.Place)
				require.InDelta(t, want.mag, *f.Properties.Mag, 0.0001)
				require.Equal(t, want.at, f.Properties.OccurredAt())
				require.Len(t, f.Geometry.Coordinates, 3)
				require.InDelta(t,
					want.lon, f.Geometry.Coordinates[0], 0.0001)
				require.Equal(t, want.ids, f.AllIDs())
				return
			}
			t.Fatalf("%s is missing", want.id)
		})
	}
}

func TestClient_AFeedWithoutQuakesIsAnError(t *testing.T) {
	for _, answer := range []string{
		`{}`, `{"type":"FeatureCollection","features":[]}`,
	} {
		_, err := fetch(t, []byte(answer))
		require.Error(t, err, answer)
	}
}

func recorded(t *testing.T) string {
	t.Helper()
	answer, err := os.ReadFile("testdata/2_5_day_december.geojson")
	require.NoError(t, err)
	return string(answer)
}

func TestClient_AFeedWithoutAFieldOfThePageIsAnError(t *testing.T) {
	const incomplete = "usgs feed: all 3 entries are incomplete"
	for field, failure := range map[string]string{
		"id":          incomplete,
		"mag":         incomplete,
		"time":        incomplete,
		"coordinates": incomplete,
		"place":       "usgs feed has no places",
		"ids":         "usgs feed has no lists of IDs",
	} {
		_, err := fetch(t, []byte(strings.ReplaceAll(
			recorded(t), `"`+field+`"`, `"renamed"`)))
		require.ErrorContains(t, err, failure, field)
	}
}

func TestClient_LeavesOutAQuakeWithoutAMagnitudeOrDepth(t *testing.T) {
	for complete, incomplete := range map[string]string{
		`"mag": 3.67`: `"mag": null`,
		`36.2435,
          9.96`: `36.2435`,
	} {
		answer := recorded(t)
		require.Contains(t, answer, complete)
		feed, err := fetch(t, []byte(
			strings.Replace(answer, complete, incomplete, 1)))
		require.NoError(t, err)
		require.Len(t, feed.Features, 2)
		require.Equal(t, "us7000u8mq", feed.Features[0].ID)
		require.Equal(t, "aka2026zmlkgb", feed.Features[1].ID)
	}
}

func TestClient_ShowsAQuakeWithoutAPlace(t *testing.T) {
	feed, err := fetch(t, []byte(strings.Replace(recorded(t),
		`"2 km SSE of Ridgely, Tennessee"`, `null`, 1)))
	require.NoError(t, err)
	require.Len(t, feed.Features, 3)
	require.Equal(t, "nm60629736", feed.Features[1].ID)
	require.Empty(t, feed.Features[1].Properties.Place)
}

func TestClient_ListsOfIDsInAnotherFormatAreAnError(t *testing.T) {
	_, err := fetch(t, []byte(strings.NewReplacer(
		`",us7000u8mq,"`, `";us7000u8mq;"`,
		`",nm60629736,us7000u8mx,"`, `";nm60629736;us7000u8mx;"`,
		`",us7000u8i9,aka2026zmlkgb,"`, `";us7000u8i9;aka2026zmlkgb;"`,
	).Replace(recorded(t))))
	require.ErrorContains(t, err, "usgs feed has no lists of IDs")
}

func TestClient_ShowsAQuakeWithoutAListOfIDs(t *testing.T) {
	feed, err := fetch(t, []byte(strings.Replace(recorded(t),
		`",us7000u8i9,aka2026zmlkgb,"`, `null`, 1)))
	require.NoError(t, err)
	require.Len(t, feed.Features, 3)
	require.Equal(t, []string{"aka2026zmlkgb"}, feed.Features[2].AllIDs())
}

func TestFeature_AlwaysHasItsOwnID(t *testing.T) {
	for _, ids := range []string{"", ",", ",b,"} {
		f := usgs.Feature{ID: "a", Properties: usgs.Properties{IDs: ids}}
		require.Contains(t, f.AllIDs(), "a")
		require.NotContains(t, f.AllIDs(), "")
	}
}
