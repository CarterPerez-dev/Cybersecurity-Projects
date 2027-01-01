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
  With the keys, Radar, AbuseIPDB and GreyNoise are used, and prices can be off.
    Radar also works alone, and nobody is asked without a key that is needed
  A feed that is off asks nobody, and the others as often as configured
  What every feed sends can go to Slack, with its name and a time
  Telegram gets an address at PUBLIC_URL, where it is heard without a login
  A feed that only repeats answers from 40 days ago fails, and is asked again
  A feed without a field that it needs fails, and the API lists nothing of it

Connects to:
  main.go - run() starts the server
  main_test.go - has setEnvironment(), startServer() and post()
  stages_test.go - uses detour and alertAbout() as well
  testdata - files of the collectors, which answer for six of the addresses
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
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/swpc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	publicURL  = "https://monitor.example.com"
	scanner    = "192.0.2.1"
	provider   = "ExampleNet"
	radarToken = "radar-token"
	abuseKey   = "abuse-key"
	noiseKey   = "noise-key"
	nvdKey     = "nvd-key"

	everySecond = `
collectors:
  coinbase: { url: "wss://prices.example.com", product_ids: ["LTC-USD"] }
  cve: { interval: 1s }
  dshield: { interval: 1s }
  gdelt: { interval: 1s }
  ioda: { interval: 1s }
  iss: { position_interval: 1s, tle_interval: 1s }
  kev: { interval: 1s }
  ransomware: { interval: 1s }
  swpc: { fast_interval: 1s }
  usgs: { interval: 1s }
  wikipedia: { interval: 1s }
`
	strictAndInAHurry = `
collectors:
  cfradar: { interval: 1s, min_confidence: 8 }
  cve: { epss_interval: 1s }
  swpc: { fast_interval: 1s, slow_interval: 1s }
`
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
	t       *testing.T
	now     time.Time
	renamed *strings.Replacer
	asked   *notebook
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
			p.t.Errorf("%s is asked without its key", r.Host)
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

type notebook struct {
	mu    sync.Mutex
	notes []string
}

func (n *notebook) add(note string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.notes = append(n.notes, note)
}

func (n *notebook) text() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return strings.Join(n.notes, "\n")
}

func (n *notebook) count(what string) int {
	return strings.Count(n.text(), what)
}

func (p providers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.asked.add(r.Host + r.URL.RequestURI() + " " + r.Header.Get("apiKey"))
	p.ServeMux.ServeHTTP(w, r)
}

func (p providers) serveSlack() (messages *notebook) {
	messages = &notebook{}
	p.HandleFunc("hooks.slack.com/",
		func(_ http.ResponseWriter, r *http.Request) {
			var message struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&message)
			messages.add(message.Text)
		})
	return messages
}

func serveProviders(
	t *testing.T,
	now time.Time,
	renamedFields ...string,
) (slack, asked *notebook) {
	t.Helper()
	renames := []string{}
	for _, field := range renamedFields {
		renames = append(renames, field, "renamed-"+field)
	}
	p := providers{
		http.NewServeMux(), t, now.UTC(), strings.NewReplacer(renames...),
		&notebook{},
	}
	for pattern, body := range map[string]string{
		"celestrak.org/NORAD/elements/gp.php": orbitAt(p.now),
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
	p.answer("api.telegram.org/", `{"ok":true,"result":true}`)
	slack = p.serveSlack()

	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	usual := http.DefaultTransport
	http.DefaultTransport = detour{usual, srv.Listener.Addr().String()}
	t.Cleanup(func() { http.DefaultTransport = usual })
	return slack, p.asked
}

func alertAbout(
	t *testing.T,
	base string,
	topics ...events.Topic,
) (accessToken string) {
	t.Helper()
	const account = `{"email":"owner@example.com","name":"Owner",
		"password":"correct horse"}`
	post[any](t, base+"/v1/auth/register", "", account)
	login, _ := post[auth.AuthResponse](
		t, base+"/v1/auth/login", "", account)
	accessToken = login.Tokens.AccessToken
	post[any](t, base+"/v1/notifications/channels", accessToken, `{
		"type":"slack","label":"mine",
		"webhook_url":"https://hooks.slack.com/services/T0/B0/x"}`)
	for _, topic := range topics {
		post[any](t, base+"/v1/me/alerts", accessToken, fmt.Sprintf(
			`{"name":"my %s rule","topic":%[1]q,"enabled":true}`, topic))
	}
	return accessToken
}

func requireAlertsFrom(
	t require.TestingT,
	slack *notebook,
	sources map[events.Topic]string,
) {
	received := slack.text()
	for topic, source := range sources {
		require.Contains(t, received, fmt.Sprintf(
			"[my %s rule] %s\n\nTopic: %[1]s\nFired: 2", topic, source))
	}
}

func requireRequests(
	t require.TestingT,
	asked *notebook,
	atLeast map[string]int,
) {
	for address, times := range atLeast {
		require.GreaterOrEqual(t, asked.count(address), times, address)
	}
}

func requireFirstRows(
	t require.TestingT,
	base string,
	lists map[string]map[string]any,
) {
	for list, fields := range lists {
		rows := load[[]map[string]any](t, base+"/v1/intel/"+list)
		require.NotEmpty(t, rows, list)
		require.Subset(t, rows[0], fields, list)
	}
}

func requireAnAddressForTelegram(t *testing.T, base, accessToken string) {
	t.Helper()
	const proxy = publicURL + "/api"
	bot, _ := post[notifications.RegisterTelegramResponse](t,
		base+"/v1/notifications/telegram", accessToken,
		`{"bot_token":"123456789:SECRET"}`)
	require.True(t, bot.WebhookRegistered)
	require.Contains(t, bot.WebhookURL, proxy+"/v1/")

	status, answer := ask(t, http.MethodPost,
		strings.Replace(bot.WebhookURL, proxy, base, 1), "", "{}")
	require.Equal(t, http.StatusUnauthorized, status)
	require.Empty(t, answer, "Telegram has a secret and no login")
}

func orbitAt(epoch time.Time) string {
	line1 := "1 25544U 98067A   " + epoch.Format("06002") +
		".00000000  .00006352  00000+0  11918-3 0  999"
	const line2 = "2 25544  51.6324  72.1812 0006646 167.1757 192.9402 " +
		"15.49996160601442"
	checksum := strings.Count(line1, "-")
	for digit := range 10 {
		checksum += digit * strings.Count(line1, strconv.Itoa(digit))
	}
	return fmt.Sprintf("ISS (ZARYA)\r\n%s%d\r\n%s\r\n",
		line1, checksum%10, line2)
}

func (p providers) serveScanSource() {
	p.answer("isc.sans.edu/api/sources/attacks/", fmt.Sprintf(
		`[{"ip":%q,"count":9,"attacks":3,"lastseen":%q}]`,
		scanner, p.now.Format(time.DateOnly)))
	p.answer("isc.sans.edu/api/ip/"+scanner, `{"ip":{"ascountry":"HK"}}`)
	p.answerWithKey("api.abuseipdb.com/api/v2/check", "Key", abuseKey,
		`{"data":{"ipAddress":"`+scanner+`","countryCode":"RU",
			"isp":"`+provider+`"}}`)
	p.answerWithKey("api.greynoise.io/v3/community/"+scanner, "key", noiseKey,
		`{"classification":"malicious","name":"`+provider+`"}`)
}

func (p providers) serveVulnerabilities() {
	p.answer("services.nvd.nist.gov/rest/json/cves/2.0", fmt.Sprintf(
		`{"format":"NVD_CVE","totalResults":1,"vulnerabilities":[{"cve":{
			"id":"CVE-2026-0001","published":%[1]q,"lastModified":%[1]q,
			"metrics":{"cvssMetricV31":[{"cvssData":{
				"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`,
		p.now.Format("2006-01-02T15:04:05.000")))
	p.answer("api.first.org/data/v1/epss", fmt.Sprintf(
		`{"status":"OK","data":[{"cve":"CVE-2026-0001","epss":"0.01",
			"percentile":"0.5","date":%q}]}`,
		p.now.Format(time.DateOnly)))
	const catalog = "www.cisa.gov/sites/default/files/feeds/" +
		"known_exploited_vulnerabilities.json"
	p.answer(catalog, fmt.Sprintf(
		`{"dateReleased":%q,"vulnerabilities":[{"cveID":"CVE-2026-0001",
			"vendorProject":"Vendor","product":"Product",
			"vulnerabilityName":"Flaw","dueDate":"2027-01-21",
			"knownRansomwareCampaignUse":"Known","dateAdded":%q}]}`,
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
			article := strings.Repeat("\t", 7) + "TERROR;" +
				strings.Repeat("\t", 19) + "\n"
			_, _ = io.WriteString(file, strings.Repeat(article, 50))
		})
}

func (p providers) serveCoinbase(snapshot string) {
	bitcoin := p.renamed.Replace(
		regexp.MustCompile(`"timestamp": "[^"]+"`).ReplaceAllString(snapshot,
			fmt.Sprintf(`"timestamp": %q`, p.now.Format(time.RFC3339Nano))))
	ether := strings.ReplaceAll(bitcoin, "BTC-USD", "ETH-USD")
	exchange := func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		for _, price := range []string{bitcoin, ether} {
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(price))
		}
		for err == nil {
			var subscription []byte
			_, subscription, err = conn.Read(r.Context())
			p.asked.add(string(subscription))
		}
	}
	p.HandleFunc("advanced-trade-ws.coinbase.com/", exchange)
	p.HandleFunc("prices.example.com/", exchange)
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

func storeADayWithoutNews(
	t *testing.T,
	databaseURL string,
	now time.Time,
) {
	t.Helper()
	db := testdb.Connect(t, databaseURL)
	_, err := db.Exec(`
		INSERT INTO kev_entries (cve_id, vendor, product, vulnerability_name,
		                         date_added, ransomware_use, payload)
		VALUES ('CVE-2025-0001', '', '', '', '2025-01-01', '', '{}')`)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO gdelt_counts (file_time, articles, themes)
		SELECT $1::timestamptz - n * interval '15 minutes', 50, '{"TERROR":0}'
		  FROM generate_series(1, 96) AS n`,
		now.UTC().Truncate(15*time.Minute))
	require.NoError(t, err)
}

func TestRun_ShowsWhatTheProvidersSend(t *testing.T) {
	const timeout, interval = 2 * time.Minute, 500 * time.Millisecond
	databaseURL := setEnvironment(t)
	t.Setenv("NOTIFICATION_ENCRYPTION_KEY",
		base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("PUBLIC_URL", publicURL)
	now := time.Now()
	slack, asked := serveProviders(t, now)
	var servers errgroup.Group

	withoutFeeds := startServer(t, &servers, noCollectors)
	requireAnAddressForTelegram(t, withoutFeeds,
		alertAbout(t, withoutFeeds, events.AllTopics()...))
	for request := range strings.Lines(asked.text()) {
		require.Regexp(t, `^(api\.telegram\.org|hooks\.slack\.com)/`,
			request, "a feed that is off asks nobody")
	}
	storeADayWithoutNews(t, databaseURL, now)

	base := startServer(t, &servers, "")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.Equal(c, []string{
			"coinbase", "cve", "dshield", "gdelt", "ioda", "iss", "iss_orbit",
			"kev", "ransomware", "swpc", "usgs", "wikipedia",
		}, working(c, base))
		require.Equal(c, []string{"PY"}, outageCountries(c, base))
		last := load[lastEvents](c, base+"/v1/snapshot")
		require.Len(c, last.Prices, 2)
		require.Equal(c, []dshield.EnrichedSource{{
			Rank: 1, Source: scanner, Reports: 9, Targets: 3, Country: "HK",
		}}, last.Scan.Sources)
	}, timeout, interval, "as installed")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		requireFirstRows(c, base, map[string]map[string]any{
			"cves": {
				"CveID": "CVE-2026-0001", "InKEV": true,
				"Severity": "CRITICAL", "CVSS": 9.8,
				"EPSSScore": 0.01, "EPSSPercentile": 0.5,
			},
			"kev": {
				"cveID": "CVE-2026-0001", "vendorProject": "Vendor",
				"product": "Product", "vulnerabilityName": "Flaw",
				"dueDate": "2027-01-21", "knownRansomwareCampaignUse": "Known",
			},
			"news":    {"slug": "Clint_Eastwood"},
			"outages": {"locations": []any{"PY"}, "networksDownPct": 82.0},
			"quakes":  {"id": "q1"},
			"ransomware": {
				"post_title": "victim", "group_name": "group", "country": "PY",
			},
		})
		requireAlertsFrom(c, slack, map[events.Topic]string{
			events.TopicCoinbasePrice:    coinbase.Name,
			events.TopicCVENew:           cve.Name,
			events.TopicEarthquake:       usgs.Name,
			events.TopicGDELTSpike:       gdelt.Name,
			events.TopicHeartbeat:        "heartbeat",
			events.TopicInternetOutage:   ioda.Name,
			events.TopicISSPosition:      iss.Name,
			events.TopicKEVAdded:         kev.Name,
			events.TopicRansomwareVictim: ransomware.Name,
			events.TopicScanFirehose:     dshield.Name,
			events.TopicSpaceWeather:     swpc.Name,
			events.TopicWikipediaITN:     wikipedia.Name,
		})
	}, timeout, interval, "with a rule for every topic")

	t.Setenv("COINBASE_ENABLED", "false")
	t.Setenv("CF_RADAR_TOKEN", radarToken)
	const scores, index = "api.first.org/", "noaa-planetary-k-index.json"
	atLeast := map[string]int{
		"bgp/hijacks/events?dateRange=1d&minConfidence=8": 2,
		scores: asked.count(scores) + 5,
		index:  asked.count(index) + 3,
	}
	base = startServer(t, &servers, strictAndInAHurry)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.Equal(c, []string{"IR", "DE"}, outageCountries(c, base))
		require.Len(c, load[[]any](c, base+"/v1/intel/hijacks"), 2)
		requireRequests(c, asked, atLeast)
	}, timeout, interval, "with Radar alone")

	t.Setenv("ABUSEIPDB_API_KEY", abuseKey)
	t.Setenv("GREYNOISE_API_KEY", noiseKey)
	base = startServer(t, &servers, "")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.Equal(c, []string{
			"cfradar", "cve", "dshield", "gdelt", "iss", "iss_orbit", "kev",
			"ransomware", "swpc", "usgs", "wikipedia",
		}, working(c, base))
		require.Equal(c, []string{"IR", "DE"}, outageCountries(c, base))
		hijacks := load[[]cfradar.EnrichedHijack](c, base+"/v1/intel/hijacks")
		require.Len(c, hijacks, 2)
		for _, hijack := range hijacks {
			require.NotNil(c, hijack.Enrichment)
			require.Equal(c, provider, hijack.Enrichment.ISP)
		}
		last := load[lastEvents](c, base+"/v1/snapshot")
		require.Empty(c, last.Prices)
		require.Equal(c, []dshield.EnrichedSource{{
			Rank: 1, Source: scanner, Reports: 9, Targets: 3, Country: "RU",
			Classification: "malicious", Actor: provider,
		}}, last.Scan.Sources)
		requireAlertsFrom(c, slack, map[events.Topic]string{
			events.TopicBGPHijack: cfradar.Name,
		})
	}, timeout, interval, "with every key and without prices")

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}

func TestRun_AFeedThatRepeatsOldAnswersFailsAndIsAskedAgain(t *testing.T) {
	setEnvironment(t)
	t.Setenv("NVD_API_KEY", nvdKey)
	_, asked := serveProviders(t, time.Now().AddDate(0, 0, -40))
	var servers errgroup.Group
	base := startServer(t, &servers, everySecond)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		names := map[state.CollectorState][]string{}
		for _, s := range load[[]state.Status](c, base+"/v1/collectors") {
			names[s.State] = append(names[s.State], s.Name)
		}
		require.Equal(c, map[state.CollectorState][]string{
			state.StateDegraded: {
				"coinbase", "cve", "dshield", "gdelt", "ioda", "iss",
				"iss_orbit", "kev", "ransomware", "swpc", "usgs", "wikipedia",
			},
		}, names)
	}, 2*time.Minute, 500*time.Millisecond)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		requireRequests(c, asked, map[string]int{
			"api.ioda.inetintel.cc.gatech.edu/":       2,
			"api.wheretheiss.at/":                     10,
			"celestrak.org/":                          2,
			"gdeltv2/lastupdate.txt":                  2,
			"earthquake.usgs.gov/":                    2,
			"en.wikipedia.org/w/api.php?action=parse": 2,
			"isc.sans.edu/api/topports/":              2,
			"prices.example.com/":                     1,
			`"product_ids":["LTC-USD"]`:               1,
			"services.swpc.noaa.gov/json/goes/":       2,
			" " + nvdKey:                              2,
			"www.cisa.gov/":                           2,
			"www.ransomware.live/":                    2,
		})
	}, 30*time.Second, 500*time.Millisecond, "every second")

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}

func TestRun_AFeedWithoutANeededFieldFailsAndShowsNothing(t *testing.T) {
	setEnvironment(t)
	serveProviders(t, time.Now(),
		"25544U", "annotations", "cveID", `cve":`, "gkg.csv", "Kp", "latitude",
		"mag", "prefixes", "price", "pubDate", "records", "text", "values")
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
			require.Len(c, names, 12)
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
