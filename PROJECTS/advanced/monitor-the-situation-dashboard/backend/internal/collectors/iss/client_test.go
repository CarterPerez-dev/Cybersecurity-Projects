/*
©AngelaMos | 2026
client_test.go

Tests for the ISS client, against local servers with recorded answers

orbitServer takes the place of CelesTrak and counts the requests.

Tests:
  The two lines of the orbit are read, and LoadTLE accepts them
  CelesTrak is asked only once, also if it refuses or fails
  An answer that is not the orbit of the station is an error
  A position without one of its values is an error, but 0 is a coordinate

Connects to:
  client.go - the code under test
  propagator.go - LoadTLE() reads the lines
  collector_test.go - uses orbitServer() and the recorded answers as well
*/

package iss_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
)

const (
	recordedLine1 = "1 25544U 98067A   26359.70258256  .00006352  00000+0  11918-3 0  9998"
	recordedLine2 = "2 25544  51.6324  72.1812 0006646 167.1757 192.9402 15.49996160601442"
	recordedTLE   = "ISS (ZARYA)             \r\n" +
		recordedLine1 + "\r\n" + recordedLine2 + "\r\n"
)

func orbitServer(
	t *testing.T,
	status int,
	answer string,
) (url string, requests *atomic.Int32) {
	t.Helper()
	requests = &atomic.Int32{}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			require.Equal(t,
				"/NORAD/elements/gp.php?CATNR=25544&FORMAT=TLE",
				r.URL.RequestURI())
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
		}),
	)
	t.Cleanup(srv.Close)
	return srv.URL, requests
}

func TestClient_ReadsTheOrbitOfTheStation(t *testing.T) {
	url, _ := orbitServer(t, http.StatusOK, recordedTLE)
	tle, err := iss.NewClient(iss.ClientConfig{TLEBaseURL: url}).
		FetchTLE(t.Context())
	require.NoError(t, err)
	require.Equal(t, recordedLine1, tle.Line1)
	require.Equal(t, recordedLine2, tle.Line2)
	require.WithinDuration(t, time.Now(), tle.FetchedAt, time.Minute)
	_, err = iss.LoadTLE(tle.Line1, tle.Line2)
	require.NoError(t, err)
}

func TestClient_AsksOnceForTheOrbit(t *testing.T) {
	for _, status := range []int{
		http.StatusForbidden,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
	} {
		url, requests := orbitServer(t, status, "GP data has not updated")
		_, err := iss.NewClient(iss.ClientConfig{TLEBaseURL: url}).
			FetchTLE(t.Context())
		require.Error(t, err)
		require.EqualValues(t, 1, requests.Load(), status)
	}
}

func TestClient_RefusesAnAnswerThatIsNoOrbit(t *testing.T) {
	for _, answer := range []string{
		"No GP data found",
		"<!DOCTYPE html>\n<html>\n<body>\n</html>",
		strings.ReplaceAll(recordedTLE, "25544", "25545"),
		strings.ReplaceAll(recordedTLE, "  51.6324", ""),
	} {
		url, _ := orbitServer(t, http.StatusOK, answer)
		_, err := iss.NewClient(iss.ClientConfig{TLEBaseURL: url}).
			FetchTLE(t.Context())
		require.ErrorContains(t, err, "iss tle", answer)
	}
}

func recordedPosition(t *testing.T) string {
	t.Helper()
	answer, err := os.ReadFile("testdata/position.json")
	require.NoError(t, err)
	return string(answer)
}

func fetchPosition(t *testing.T, answer string) (iss.Position, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/v1/satellites/25544", r.URL.Path)
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	return iss.NewClient(iss.ClientConfig{PositionBaseURL: srv.URL}).
		FetchPosition(t.Context())
}

func TestClient_AnAnswerWithoutAFieldOfThePanelIsAnError(t *testing.T) {
	answers := []string{`{}`, `{"error":"satellite not found","status":404}`}
	for _, field := range []string{
		"latitude", "longitude", "altitude", "velocity", "timestamp",
	} {
		answers = append(answers, strings.Replace(
			recordedPosition(t), `"`+field+`"`, `"renamed"`, 1))
	}
	for _, answer := range answers {
		_, err := fetchPosition(t, answer)
		require.ErrorContains(t, err, "iss position: incomplete answer", answer)
	}
}

func TestClient_ReadsThePosition(t *testing.T) {
	position, err := fetchPosition(t, recordedPosition(t))
	require.NoError(t, err)
	require.InDelta(t, -29.8876, position.Latitude, 0.0001)
	require.InDelta(t, 94.9352, position.Longitude, 0.0001)
	require.InDelta(t, 422.5, position.Altitude, 0.1)
	require.InDelta(t, 27574.2, position.Velocity, 0.1)
	require.WithinDuration(t, time.Now(), position.FetchedAt, time.Minute)
}

func TestClient_TheStationCanCrossTheEquatorAndTheMeridian(t *testing.T) {
	position, err := fetchPosition(t, `{"latitude":0,"longitude":0,
		"altitude":420,"velocity":27600,"timestamp":1798349013}`)
	require.NoError(t, err)
	require.Zero(t, position.Latitude)
	require.Zero(t, position.Longitude)
}
