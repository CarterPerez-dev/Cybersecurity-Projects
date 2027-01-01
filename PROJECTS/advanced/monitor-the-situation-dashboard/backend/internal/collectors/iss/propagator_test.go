/*
©AngelaMos | 2026
propagator_test.go

Tests for the computed orbit, against a position that somebody else published

The elements and the answer of wheretheiss.at are from the same day in December
2026, so the station has to be where that answer says.

Tests:
  The computed position is the published one
  An observer below the station looks straight up, and others look towards it
  Damaged lines are an error, and never the end of the process

Connects to:
  propagator.go, tle.go - the code under test
  client_test.go - has the recorded lines, withChecksum() and fetchPosition()
*/

package iss_test

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
)

func publishedPosition(t *testing.T) (iss.Sat, iss.Position) {
	t.Helper()
	published, err := fetchPosition(t, recordedPosition(t))
	require.NoError(t, err)
	sat, err := iss.LoadTLE(recordedLine1, recordedLine2)
	require.NoError(t, err)
	return sat, published
}

func TestPropagate_AgreesWithThePublishedPosition(t *testing.T) {
	sat, published := publishedPosition(t)
	lat, lon, altitude := iss.Propagate(
		sat, time.Unix(published.Timestamp, 0))
	require.InDelta(t, published.Latitude, lat, 0.1)
	require.InDelta(t, published.Longitude, lon, 0.1)
	require.InDelta(t, published.Altitude, altitude, 1)
}

func TestLookAngles_PointAtTheStation(t *testing.T) {
	const degrees, straightUp = 5, 90.0
	sat, published := publishedPosition(t)
	when := time.Unix(published.Timestamp, 0)

	_, elevation, distance := iss.LookAngles(
		sat, when, published.Latitude, published.Longitude, 0)
	require.InDelta(t, straightUp, elevation, 3)
	require.InDelta(t, published.Altitude, distance, 10)

	for name, tc := range map[string]struct {
		north, east float64
		azimuth     float64
	}{
		"from the north": {north: degrees, azimuth: 180},
		"from the south": {north: -degrees, azimuth: 0},
		"from the west":  {east: -degrees, azimuth: 90},
		"from the east":  {east: degrees, azimuth: 270},
	} {
		t.Run(name, func(t *testing.T) {
			azimuth, elevation, distance := iss.LookAngles(sat, when,
				published.Latitude+tc.north, published.Longitude+tc.east, 0)
			require.InDelta(t, 0, math.Remainder(azimuth-tc.azimuth, 360), 3)
			require.InDelta(t, straightUp/2, elevation, 15)
			require.InDelta(t, 700, distance, 60)
		})
	}
}

func TestLoadTLE_RefusesDamagedLines(t *testing.T) {
	damaged := func(line, part, instead string) string {
		require.Contains(t, line, part)
		return withChecksum(strings.Replace(line, part, instead, 1))
	}
	for name, lines := range map[string][2]string{
		"no lines at all": {"not a tle", "really not a tle"},
		"a letter in a number": {
			recordedLine1, damaged(recordedLine2, "51.6324", "51.6x24"),
		},
		"an exponent that is no number": {
			damaged(recordedLine1, "11918-3", "11918-x"), recordedLine2,
		},
		"a line that ends early": {recordedLine1[:40], recordedLine2},
		"a day that the year does not have": {
			damaged(recordedLine1, "26359", "26366"), recordedLine2,
		},
		"another digit": {
			strings.Replace(recordedLine1, "26359", "26358", 1), recordedLine2,
		},
		"lines of two satellites": {
			damaged(recordedLine1, "25544", "25545"), recordedLine2,
		},
		"lines in the wrong order": {recordedLine2, recordedLine1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := iss.LoadTLE(lines[0], lines[1])
			require.ErrorContains(t, err, "parse TLE")
		})
	}
}
