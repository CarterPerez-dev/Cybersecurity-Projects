/*
©AngelaMos | 2026
feeds_test.go

Tests for all feeds at once, from the answers of the providers to the API

Each test starts the real server with a Postgres and a Redis in containers.
detour sends every request for another machine to one local server, where
providers has an answer for each address. The answers can be as old as a test
wants, or have other names for some of their fields.

Tests:
  Without any key, every feed works and the API has what the providers sent
  With the keys, Radar, AbuseIPDB and GreyNoise are used, and prices can be off
  A feed that only repeats answers from 40 days ago fails
  A feed without a field that it needs fails, and the API lists nothing of it

Connects to:
  main.go - run() starts the server
  main_test.go - has setEnvironment() and startServer()
  testdata - files of the collectors, which answer for seven of the addresses
*/

package main

import (
	"archive/zip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
)

const (
	scanner    = "192.0.2.1"
	radarToken = "radar-token"
	abuseKey   = "abuse-key"
	noiseKey   = "noise-key"
)

type detour struct {
	next   http.RoundTripper
	server string
}

func (d detour) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Hostname() == "127.0.0.1" {
		return d.next.RoundTrip(req)
	}
	local := req.Clone(req.Context())
	local.Host = req.URL.Host
	local.URL.Scheme, local.URL.Host = "http", d.server
	return d.next.RoundTrip(local)
}

type providers struct {
	*http.ServeMux
	now     time.Time
	renamed *strings.Replacer
}

func (p providers) send(w io.Writer, body string) {
	_, _ = p.renamed.WriteString(w, body)
}

func (p providers) answer(pattern, body string) {
	p.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
		p.send(w, body)
	})
}

func (p providers) answerWithKey(pattern, header, key, body string) {
	p.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(header) != key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p.send(w, body)
	})
}

func recording(t *testing.T, collector, file string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(
		"..", "..", "internal", "collectors", collector, "testdata", file))
	require.NoError(t, err)
	return string(body)
}

func serveProviders(t *testing.T, now time.Time, renamedFields ...string) {
	t.Helper()
	renames := []string{}
	for _, field := range renamedFields {
		renames = append(renames, field, "renamed-"+field)
	}
	p := providers{
		http.NewServeMux(), now.UTC(), strings.NewReplacer(renames...),
	}
	for pattern, body := range map[string]string{
		"celestrak.org/NORAD/elements/gp.php": recording(
			t, "iss", "tle.txt"),
		"isc.sans.edu/api/dailysummary/": recording(
			t, "dshield", "dailysummary.json"),
		"isc.sans.edu/api/topports/": recording(
			t, "dshield", "topports.json"),
	} {
		p.answer(pattern, body)
	}
	p.serveScanSource()
	p.serveVulnerabilities()
	p.serveCurrentReadings()
	p.serveWikipedia(recording(t, "wikipedia", "itn_december.json"))
	p.serveIODA()
	p.serveGDELT()
	p.serveCoinbase(recording(t, "coinbase", "snapshot.json"))
	for path, file := range map[string]string{
		"annotations/outages": "outages.json",
		"bgp/hijacks/events":  "hijacks.json",
	} {
		p.answerWithKey("api.cloudflare.com/client/v4/radar/"+path,
			"Authorization", "Bearer "+radarToken,
			recording(t, "cfradar", file))
	}

	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	usual := http.DefaultTransport
	http.DefaultTransport = detour{usual, srv.Listener.Addr().String()}
	t.Cleanup(func() { http.DefaultTransport = usual })
}

func (p providers) serveScanSource() {
	p.answer("isc.sans.edu/api/sources/attacks/", fmt.Sprintf(
		`[{"ip":%q,"count":9,"attacks":3,"lastseen":%q}]`,
		scanner, p.now.Format(time.DateOnly)))
	p.answer("isc.sans.edu/api/ip/"+scanner, `{"ip":{"ascountry":"HK"}}`)
	p.answerWithKey("api.abuseipdb.com/api/v2/check", "Key", abuseKey,
		`{"data":{"ipAddress":"`+scanner+`","countryCode":"RU"}}`)
	p.answerWithKey("api.greynoise.io/v3/community/"+scanner, "key", noiseKey,
		`{"classification":"malicious","name":"unknown"}`)
}

func (p providers) serveVulnerabilities() {
	p.answer("services.nvd.nist.gov/rest/json/cves/2.0", fmt.Sprintf(
		`{"format":"NVD_CVE","totalResults":1,"vulnerabilities":[{"cve":{
			"id":"CVE-2026-0001","published":%[1]q,"lastModified":%[1]q,
			"metrics":{}}}]}`,
		p.now.Format("2006-01-02T15:04:05.000")))
	p.answer("api.first.org/data/v1/epss", fmt.Sprintf(
		`{"status":"OK","data":[{"cve":"CVE-2026-0001","epss":"0.01",
			"percentile":"0.5","date":%q}]}`,
		p.now.Format(time.DateOnly)))
	const catalog = "www.cisa.gov/sites/default/files/feeds/" +
		"known_exploited_vulnerabilities.json"
	p.answer(catalog, fmt.Sprintf(
		`{"dateReleased":%q,"vulnerabilities":[{"cveID":"CVE-2026-0001",
			"vendorProject":"Vendor","product":"Product","dateAdded":%q}]}`,
		p.now.Format(time.RFC3339), p.now.Format(time.DateOnly)))
}

func (p providers) serveCurrentReadings() {
	p.answer("api.wheretheiss.at/v1/satellites/25544", fmt.Sprintf(
		`{"latitude":1,"longitude":2,"altitude":420,"velocity":27570,
			"timestamp":%d}`,
		p.now.Unix()))
	const quakes = "earthquake.usgs.gov/earthquakes/feed/v1.0/summary/"
	p.answer(quakes+"2.5_day.geojson", fmt.Sprintf(
		`{"metadata":{"generated":%[1]d},"features":[{"id":"q1",
			"properties":{"mag":3,"place":"Paraguay","time":%[1]d,
				"ids":",q1,"},
			"geometry":{"type":"Point","coordinates":[1,2,3]}}]}`,
		p.now.UnixMilli()))
	p.answer("www.ransomware.live/rss.xml", fmt.Sprintf(
		`<rss><channel><item><link>https://www.ransomware.live/id/%s</link>
			<pubDate>%s</pubDate><category>PY</category></item></channel></rss>`,
		base64.RawURLEncoding.EncodeToString([]byte("victim@group")),
		p.now.Format(time.RFC1123Z)))
	for path, fields := range map[string]string{
		"json/rtsw/rtsw_wind_1m.json": `"active":true,"proton_speed":400,
			"proton_density":5`,
		"json/rtsw/rtsw_mag_1m.json":           `"active":true,"bz_gsm":1`,
		"json/goes/primary/xrays-1-day.json":   `"flux":1,"energy":"0.1-0.8nm"`,
		"products/noaa-planetary-k-index.json": `"Kp":2`,
	} {
		p.answer("services.swpc.noaa.gov/"+path, fmt.Sprintf(
			`[{"time_tag":%q,%s}]`, p.now.Format(time.DateTime), fields))
	}
}

func (p providers) serveWikipedia(page string) {
	p.HandleFunc("en.wikipedia.org/w/api.php",
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("action") == "parse" {
				p.send(w, page)
				return
			}
			p.send(w, fmt.Sprintf(
				`{"query":{"pages":[{"revisions":[{"timestamp":%q}]}]}}`,
				p.now.Format(time.RFC3339)))
		})
}

func (p providers) serveIODA() {
	const host, step = "api.ioda.inetintel.cc.gatech.edu", 600
	began := p.now.Add(-5 * time.Hour).Unix()
	reply := func(w http.ResponseWriter, data any) {
		body, _ := json.Marshal(map[string]any{"data": data})
		p.send(w, string(body))
	}
	p.HandleFunc(host+"/v2/outages/events",
		func(w http.ResponseWriter, _ *http.Request) {
			reply(w, []any{map[string]any{
				"entity": map[string]any{"code": "PY"},
				"from":   began - step, "until": p.now.Unix(),
			}})
		})
	p.HandleFunc(host+"/v2/signals/raw/country/{country}",
		func(w http.ResponseWriter, r *http.Request) {
			from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
			values := []int{}
			for at := from; at <= p.now.Unix(); at += step {
				if r.PathValue("country") == "PY" && at >= began {
					values = append(values, 180)
					continue
				}
				values = append(values, 1000)
			}
			reply(w, [][]any{{map[string]any{
				"from": from, "step": step, "values": values,
			}}})
		})
}

func (p providers) serveGDELT() {
	const files = "data.gdeltproject.org/gdeltv2/"
	p.answer(files+"lastupdate.txt", fmt.Sprintf(
		"1 0 http://%s%s.gkg.csv.zip\n", files,
		p.now.Truncate(15*time.Minute).Format("20060102150405")))
	p.HandleFunc(files+"{file}",
		func(w http.ResponseWriter, r *http.Request) {
			archive := zip.NewWriter(w)
			defer archive.Close()
			file, _ := archive.Create(
				strings.TrimSuffix(r.PathValue("file"), ".zip"))
			_, _ = io.WriteString(file, strings.Repeat("\t", 7)+"TERROR;"+
				strings.Repeat("\t", 19)+"\n")
		})
}

func (p providers) serveCoinbase(snapshot string) {
	bitcoin := p.renamed.Replace(
		regexp.MustCompile(`"timestamp": "[^"]+"`).ReplaceAllString(snapshot,
			fmt.Sprintf(`"timestamp": %q`, p.now.Format(time.RFC3339Nano))))
	ether := strings.ReplaceAll(bitcoin, "BTC-USD", "ETH-USD")
	p.HandleFunc("advanced-trade-ws.coinbase.com/",
		func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			for _, price := range []string{bitcoin, ether} {
				_ = conn.Write(
					r.Context(), websocket.MessageText, []byte(price))
			}
			for err == nil {
				_, _, err = conn.Read(r.Context())
			}
		})
}

func load[T any](t require.TestingT, address string) T {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, address)
	var body struct {
		Data T `json:"data"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body.Data
}

func working(t require.TestingT, base string) []string {
	names := []string{}
	for _, status := range load[[]state.Status](t, base+"/v1/collectors") {
		if status.State == state.StateHealthy && !status.Stale {
			names = append(names, status.Name)
		}
	}
	return names
}

func outageCountries(t require.TestingT, base string) []string {
	countries := []string{}
	for _, o := range load[[]outage.Outage](t, base+"/v1/intel/outages") {
		countries = append(countries, o.Locations...)
	}
	return countries
}

type lastEvents struct {
	Prices map[string]any `json:"coinbase_price"`
	Scan   struct {
		Sources []dshield.EnrichedSource `json:"topips"`
	} `json:"scan_firehose"`
}

func TestRun_ShowsWhatTheProvidersSend(t *testing.T) {
	const timeout, interval = 2 * time.Minute, 500 * time.Millisecond
	setEnvironment(t)
	serveProviders(t, time.Now())
	var servers errgroup.Group

	base := startServer(t, &servers, "")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.Equal(c, []string{
			"coinbase", "cve", "dshield", "gdelt", "ioda", "iss", "kev",
			"ransomware", "swpc", "usgs", "wikipedia",
		}, working(c, base))
		require.Equal(c, []string{"PY"}, outageCountries(c, base))
		last := load[lastEvents](c, base+"/v1/snapshot")
		require.Len(c, last.Prices, 2)
		require.Equal(c, []dshield.EnrichedSource{{
			Rank: 1, Source: scanner, Reports: 9, Targets: 3, Country: "HK",
		}}, last.Scan.Sources)
	}, timeout, interval, "as installed")

	for name, value := range map[string]string{
		"CF_RADAR_TOKEN":    radarToken,
		"ABUSEIPDB_API_KEY": abuseKey,
		"GREYNOISE_API_KEY": noiseKey,
		"COINBASE_ENABLED":  "false",
	} {
		t.Setenv(name, value)
	}
	base = startServer(t, &servers, "")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.Equal(c, []string{
			"cfradar", "cve", "dshield", "gdelt", "iss", "kev",
			"ransomware", "swpc", "usgs", "wikipedia",
		}, working(c, base))
		require.Equal(c, []string{"IR", "DE"}, outageCountries(c, base))
		require.Len(c, load[[]any](c, base+"/v1/intel/hijacks"), 2)
		last := load[lastEvents](c, base+"/v1/snapshot")
		require.Empty(c, last.Prices)
		require.Equal(c, []dshield.EnrichedSource{{
			Rank: 1, Source: scanner, Reports: 9, Targets: 3, Country: "RU",
			Classification: "malicious",
		}}, last.Scan.Sources)
	}, timeout, interval, "with every key and without prices")

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}

func TestRun_AFeedThatRepeatsOldAnswersFails(t *testing.T) {
	setEnvironment(t)
	serveProviders(t, time.Now().AddDate(0, 0, -40))
	var servers errgroup.Group
	base := startServer(t, &servers, "")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		names := map[state.CollectorState][]string{}
		for _, s := range load[[]state.Status](c, base+"/v1/collectors") {
			names[s.State] = append(names[s.State], s.Name)
		}
		require.Equal(c, map[state.CollectorState][]string{
			state.StateDegraded: {
				"coinbase", "cve", "dshield", "gdelt", "ioda", "iss", "kev",
				"ransomware", "swpc", "usgs", "wikipedia",
			},
		}, names)
	}, 2*time.Minute, 500*time.Millisecond)

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}

func TestRun_AFeedWithoutANeededFieldFailsAndShowsNothing(t *testing.T) {
	setEnvironment(t)
	serveProviders(t, time.Now(),
		"annotations", "cveID", `cve":`, "gkg.csv", "Kp", "latitude", "mag",
		"prefixes", "price", "pubDate", "records", "text", "values")
	var servers errgroup.Group
	for outages, token := range map[string]string{
		ioda.Name:    "",
		cfradar.Name: radarToken,
	} {
		t.Setenv("CF_RADAR_TOKEN", token)
		base := startServer(t, &servers, "")
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			names := []string{}
			for _, s := range load[[]state.Status](c, base+"/v1/collectors") {
				names = append(names, s.Name)
				require.Equal(c, state.StateDegraded, s.State, s.Name)
			}
			require.Len(c, names, 11)
			require.Contains(c, names, outages)
		}, 2*time.Minute, 500*time.Millisecond)

		last := load[map[string]json.RawMessage](t, base+"/v1/snapshot")
		require.Subset(t, []string{"heartbeat", "space_weather"},
			slices.Collect(maps.Keys(last)))
		require.NotContains(t, string(last["space_weather"]), "kp")
		for _, list := range []string{
			"cves", "hijacks", "kev", "news", "outages", "quakes", "ransomware",
		} {
			require.Empty(t, load[[]any](t, base+"/v1/intel/"+list), list)
		}
	}
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}
