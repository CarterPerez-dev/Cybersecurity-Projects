/*
©AngelaMos | 2026
client_test.go

Tests for the NOAA client, against a local server with recorded files

Tests:
  The solar wind and the magnetic field are those of the active spacecraft
  Kp and both channels of the X-rays are read
  Rows without an active spacecraft are an error
  A row without its number, or with another name for it, is not read as 0
  Times are read with and without a zone

Connects to:
  client.go - the code under test
  collector_test.go - names the channels, uses recorded() and answering()
*/

package swpc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/swpc"
)

const (
	routePlasma = "/json/rtsw/rtsw_wind_1m.json"
	routeMag    = "/json/rtsw/rtsw_mag_1m.json"
	routeKp     = "/products/noaa-planetary-k-index.json"
	routeXray   = "/json/goes/primary/xrays-1-day.json"
)

func recorded(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return string(body)
}

func answering(t *testing.T, route, answer string) *swpc.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(route, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(answer))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return swpc.NewClient(swpc.ClientConfig{BaseURL: srv.URL})
}

func at(hour, minute int) time.Time {
	return time.Date(2026, 12, 27, hour, minute, 0, 0, time.UTC)
}

func TestClient_ReadsTheSolarWindOfTheActiveSpacecraft(t *testing.T) {
	rows, err := answering(t, routePlasma, recorded(t, "plasma.json")).
		FetchPlasma(t.Context())
	require.NoError(t, err)
	require.Equal(t, []swpc.PlasmaTick{
		{
			TimeTag: at(5, 15), Speed: "401.1", Density: "1.82",
			Temperature: "114009",
		},
		{
			TimeTag: at(5, 16), Speed: "398.5", Density: "1.89",
			Temperature: "99274",
		},
	}, rows)
}

func TestClient_ReadsTheMagneticFieldOfTheActiveSpacecraft(t *testing.T) {
	rows, err := answering(t, routeMag, recorded(t, "mag.json")).
		FetchMag(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, at(5, 18), rows[0].TimeTag)
	require.Equal(t, swpc.MagTick{
		TimeTag: at(5, 19), BxGSM: "-3.12", ByGSM: "3.24", BzGSM: "1.19",
		LonGSM: "133.83", LatGSM: "14.73", Bt: "4.69",
	}, rows[1])
}

func TestClient_ReadsKp(t *testing.T) {
	rows, err := answering(t, routeKp, recorded(t, "kp.json")).
		FetchKp(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, swpc.KpTick{
		TimeTag: at(0, 0), Kp: 1.33, ARunning: 5, StationCount: 8,
	}, rows[2])
}

func TestClient_ReadsBothChannelsOfTheXrays(t *testing.T) {
	rows, err := answering(t, routeXray, recorded(t, "xray.json")).
		FetchXray(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 4)
	require.Equal(t, swpc.XrayTick{
		TimeTag: at(5, 19), Satellite: 18, Energy: flareChannel,
		Flux: 6.001864676363766e-07, ObservedFlux: 6.189910095599771e-07,
	}, rows[2])
	require.Equal(t, otherChannel, rows[3].Energy)
}

func TestClient_ReportsThatNoSpacecraftIsActive(t *testing.T) {
	_, err := answering(t, routePlasma, strings.ReplaceAll(
		recorded(t, "plasma.json"), `"active": true`, `"active": false`)).
		FetchPlasma(t.Context())
	require.ErrorContains(t, err, "active spacecraft")
}

func count[T any](
	fetch func(*swpc.Client, context.Context) ([]T, error),
) func(*testing.T, *swpc.Client) int {
	return func(t *testing.T, client *swpc.Client) int {
		t.Helper()
		rows, err := fetch(client, t.Context())
		require.NoError(t, err)
		return len(rows)
	}
}

func TestClient_ARowWithoutAReadingIsNotAReadingOfZero(t *testing.T) {
	solarWind := count((*swpc.Client).FetchPlasma)
	magneticField := count((*swpc.Client).FetchMag)
	kp := count((*swpc.Client).FetchKp)
	for _, tc := range []struct {
		route, file, field, missing string
		count                       func(*testing.T, *swpc.Client) int
	}{
		{routePlasma, "plasma.json", "proton_speed", "398.5", solarWind},
		{routePlasma, "plasma.json", "proton_density", "1.89", solarWind},
		{routeMag, "mag.json", "bz_gsm", "1.19", magneticField},
		{routeKp, "kp.json", "Kp", "1.67", kp},
	} {
		t.Run(tc.field, func(t *testing.T) {
			usual, name := recorded(t, tc.file), `"`+tc.field+`": `
			all := tc.count(t, answering(t, tc.route, usual))
			require.Equal(t, all-1, tc.count(t, answering(t, tc.route,
				strings.ReplaceAll(usual, name+tc.missing, name+"null"))))
			require.Zero(t, tc.count(t, answering(t, tc.route,
				strings.ReplaceAll(usual, name, `"renamed": `))))
		})
	}
}

func TestParseSWPCTime_AcceptsAllKnownFormats(t *testing.T) {
	cases := []string{
		"2026-05-02 08:20:00.000",
		"2026-04-25T00:00:00",
		"2026-05-01T08:24:00Z",
		"2026-05-01 15:50:32.247",
	}
	for _, s := range cases {
		got, err := swpc.ParseTime(s)
		require.NoError(t, err, "input %q", s)
		require.False(t, got.IsZero())
	}
}
