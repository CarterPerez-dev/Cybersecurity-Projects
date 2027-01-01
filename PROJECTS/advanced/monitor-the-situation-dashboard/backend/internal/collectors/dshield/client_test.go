/*
©AngelaMos | 2026
client_test.go

Tests for the DShield client, against a local server with recorded lists

The recorded lists are those of December 26, 2026. moveTo moves their dates to
the day that the client asks for, so they always look current.

Tests:
  The sources are translated, the ports and the totals arrive as they are
  Sources that were not seen since the day before are left out
  A list without a current entry, or without a field of the panel, is an error
  The client asks for the lists of the day before
  After a refusal with a 429 it sends no further request

Connects to:
  client.go - the code under test
  testdata - the recorded lists
*/

package dshield_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
)

const recordedDay = "2026-12-26"

var recordings = map[string]struct{ path, file string }{
	dshield.KindTopPorts: {
		"/api/topports/records/10/{day}", "topports.json",
	},
	dshield.KindTopIPs: {
		"/api/sources/attacks/10/{day}", "sources.json",
	},
	dshield.KindDailySummary: {
		"/api/dailysummary/{day}/{end}", "dailysummary.json",
	},
}

func moveTo(t *testing.T, asked, answer string) string {
	t.Helper()
	from, err := time.Parse(time.DateOnly, recordedDay)
	require.NoError(t, err)
	to, err := time.Parse(time.DateOnly, asked)
	require.NoError(t, err)
	dates := []string{}
	for offset := -1; offset <= 1; offset++ {
		dates = append(dates,
			from.AddDate(0, 0, offset).Format(time.DateOnly),
			to.AddDate(0, 0, offset).Format(time.DateOnly))
	}
	return strings.NewReplacer(dates...).Replace(answer)
}

func recorded(t *testing.T, kind string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", recordings[kind].file))
	require.NoError(t, err)
	return string(body)
}

func fetchAll(
	t *testing.T,
	changed map[string]string,
) (map[string]string, error) {
	t.Helper()
	mux := http.NewServeMux()
	for kind, recording := range recordings {
		answer, isChanged := changed[kind]
		if !isChanged {
			answer = recorded(t, kind)
		}
		mux.HandleFunc(recording.path,
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(moveTo(t, r.PathValue("day"), answer)))
			})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	snaps, err := dshield.NewClient(dshield.ClientConfig{BaseURL: srv.URL}).
		FetchAll(t.Context())
	lists := map[string]string{}
	for _, snap := range snaps {
		lists[snap.Kind] = string(snap.Payload)
	}
	return lists, err
}

func TestClient_ReadsTheRecordedLists(t *testing.T) {
	t.Parallel()
	lists, err := fetchAll(t, nil)
	require.NoError(t, err)
	require.Len(t, lists, len(recordings))

	require.JSONEq(t, `[
		{"rank":1,"source":"89.248.163.200","reports":364709,"targets":9396},
		{"rank":2,"source":"91.191.209.198","reports":157503,"targets":8153},
		{"rank":3,"source":"185.94.111.1","reports":92652,"targets":7310},
		{"rank":4,"source":"74.50.61.103","reports":126939,"targets":5888},
		{"rank":5,"source":"66.240.205.34","reports":70310,"targets":4671},
		{"rank":6,"source":"207.90.244.6","reports":50541,"targets":4525},
		{"rank":7,"source":"80.82.77.33","reports":86187,"targets":4497},
		{"rank":8,"source":"80.82.77.139","reports":86409,"targets":4488},
		{"rank":9,"source":"207.90.244.3","reports":118978,"targets":4466},
		{"rank":10,"source":"71.6.199.23","reports":76945,"targets":4282}
	]`, lists[dshield.KindTopIPs])

	var ports map[string]json.RawMessage
	require.NoError(t,
		json.Unmarshal([]byte(lists[dshield.KindTopPorts]), &ports))
	require.JSONEq(t, `{"rank":1,"targetport":443,"records":753850,
		"targets":269,"sources":8001}`, string(ports["0"]))
	require.Contains(t, lists[dshield.KindDailySummary],
		`"records":12083345,"sources":133139,"targets":476`)
}

func TestClient_LeavesOutSourcesThatHaveStopped(t *testing.T) {
	t.Parallel()
	lists, err := fetchAll(t, map[string]string{dshield.KindTopIPs: `[
		{"ip":"192.0.2.1","attacks":9,"count":90,"lastseen":"2026-12-25"},
		{"ip":"192.0.2.2","attacks":8,"count":80,"lastseen":"2026-12-26"},
		{"ip":"192.0.2.3","attacks":7,"count":70,"lastseen":"2026-12-25"},
		{"ip":"192.0.2.4","attacks":6,"count":60,"lastseen":"2026-12-27"}]`})
	require.NoError(t, err)
	require.JSONEq(t, `[
		{"rank":1,"source":"192.0.2.2","reports":80,"targets":8},
		{"rank":2,"source":"192.0.2.4","reports":60,"targets":6}
	]`, lists[dshield.KindTopIPs])
}

func TestClient_AListWithoutACurrentEntryIsAnError(t *testing.T) {
	t.Parallel()
	const (
		empty   = "no entries in "
		noPorts = `{"date":"2026-12-26","limit":10}`
		refused = `{"error":["End date must be less than today"]}`
		stopped = "no source seen since "
	)
	for name, tc := range map[string]struct{ kind, failure, answer string }{
		"a day without ports":   {dshield.KindTopPorts, empty, noPorts},
		"no ports":              {dshield.KindTopPorts, empty, `[]`},
		"totals of another day": {dshield.KindDailySummary, empty + refused, refused},
		"no totals":             {dshield.KindDailySummary, empty, `[]`},
		"null":                  {dshield.KindDailySummary, empty, `null`},
		"totals as text": {
			dshield.KindDailySummary, "json: cannot unmarshal", `[{
				"date":"2026-12-26","records":"9","sources":"3","targets":"1"
			}]`,
		},
		"no sources": {dshield.KindTopIPs, stopped, `[]`},
		"sources that have all stopped": {dshield.KindTopIPs, stopped, `[
			{"ip":"192.0.2.1","attacks":9,"count":90,"lastseen":"2026-12-25"},
			{"ip":"192.0.2.2","attacks":8,"count":80,"lastseen":"2026-05-01"}]`},
		"sources without an address": {dshield.KindTopIPs, stopped, `[
			{"ip":null,"attacks":9,"count":90,"lastseen":"2026-12-26"}]`},
		"sources without reports": {dshield.KindTopIPs, stopped, `[
			{"ip":"192.0.2.1","attacks":9,"count":null,
			 "lastseen":"2026-12-26"}]`},
		"sources without targets": {dshield.KindTopIPs, stopped, `[
			{"ip":"192.0.2.1","attacks":null,"count":90,
			 "lastseen":"2026-12-26"}]`},
		"sources without a date": {dshield.KindTopIPs, stopped, `[
			{"ip":"192.0.2.1","attacks":9,"count":90}]`},
		"another format": {dshield.KindTopIPs, "json: cannot unmarshal", `{"0":
			{"ip":"192.0.2.1","attacks":9,"count":90,"lastseen":"2026-12-26"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lists, err := fetchAll(t, map[string]string{tc.kind: tc.answer})
			require.ErrorContains(t, err,
				"dshield "+tc.kind+": "+tc.failure)
			require.Empty(t, lists)
		})
	}
}

func TestClient_AListWithoutAFieldOfThePanelIsAnError(t *testing.T) {
	t.Parallel()
	for kind, fields := range map[string][]string{
		dshield.KindTopPorts:     {"rank", "targetport", "records", "sources"},
		dshield.KindDailySummary: {"date", "records", "sources", "targets"},
	} {
		for _, field := range fields {
			t.Run(kind+" "+field, func(t *testing.T) {
				t.Parallel()
				_, err := fetchAll(t, map[string]string{
					kind: strings.ReplaceAll(
						recorded(t, kind), `"`+field+`"`, `"renamed"`),
				})
				require.ErrorContains(t, err,
					"dshield "+kind+": incomplete entry {")
			})
		}
	}
}

func TestClient_StopsAskingWhenItIsRefused(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
		}),
	)
	defer srv.Close()
	client := dshield.NewClient(dshield.ClientConfig{BaseURL: srv.URL})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for range 2 {
		_, err := client.FetchAll(ctx)
		require.ErrorContains(t, err, "rate limited until")
	}
	require.EqualValues(t, 1, requests.Load())
}

func listsOf(day string) []string {
	return []string{
		"/api/topports/records/5/" + day + "?json",
		"/api/sources/attacks/5/" + day + "?json",
		"/api/dailysummary/" + day + "/" + day + "?json",
	}
}

func TestClient_AsksForTheListsOfYesterday(t *testing.T) {
	t.Parallel()
	yesterday := func() string {
		return time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	}
	asked := []string{}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, r.URL.RequestURI())
			_, _ = w.Write([]byte(moveTo(t, yesterday(), `[{"ip":"192.0.2.1",
				"attacks":9,"count":90,"lastseen":"2026-12-27",
				"rank":1,"targetport":443,
				"date":"2026-12-26","records":90,"sources":3,"targets":9}]`)))
		}),
	)
	defer srv.Close()

	due := [][]string{listsOf(yesterday())}
	_, err := dshield.NewClient(dshield.ClientConfig{
		BaseURL: srv.URL, TopN: 5,
	}).FetchAll(t.Context())
	require.NoError(t, err)
	due = append(due, listsOf(yesterday()))
	require.Contains(t, due, asked)
}
