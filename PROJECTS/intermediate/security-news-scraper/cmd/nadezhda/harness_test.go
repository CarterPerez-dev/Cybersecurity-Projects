/*
©AngelaMos | 2026
harness_test.go

Helpers that run the real commands without the internet

newLab gives a test its own home directory, database, config file, and feed
server. It also replaces http.DefaultTransport: the CVE List, CISA, and EPSS
give the answers that the test prepared, and a request to any other host than
this machine is an error. Commands run as plain functions, so set changes the
variable of a flag for one test and no flag is parsed. passHours moves the
stored times into the past, so no test has to wait.

Connects to:
  alerts_test.go, ideate_test.go, root_test.go, scrape_test.go - use the lab
*/

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/setup"
)

const (
	routerCVE = "CVE-2026-1234"

	clipboardEscape = "\x1b]52;c;ZWNobyBwd25lZA==\x07"
	errorMessage    = `{"error":"an API key is required"}`
)

type story struct {
	title     string
	link      string
	body      string
	published time.Time
}

func hoursAgo(n int) time.Time { return time.Now().Add(-time.Duration(n) * time.Hour) }

func rssFeed(stories ...story) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><rss version="2.0"><channel><title>feed</title>`)
	for _, s := range stories {
		fmt.Fprintf(&b, `<item><title>%s</title><link>%s</link><description><![CDATA[%s]]></description>`, s.title, s.link, s.body)
		if !s.published.IsZero() {
			fmt.Fprintf(&b, `<pubDate>%s</pubDate>`, s.published.Format(time.RFC1123Z))
		}
		b.WriteString(`</item>`)
	}
	b.WriteString(`</channel></rss>`)
	return b.String()
}

type answer struct {
	status     int
	body       string
	retryAfter string
}

func ok(body string) answer { return answer{status: http.StatusOK, body: body} }

func cveRecord(score float64, description string) answer {
	return cveRecordFor(routerCVE, score, description)
}

func cveRecordFor(id string, score float64, description string) answer {
	body, _ := json.Marshal(map[string]any{
		"cveMetadata": map[string]any{"cveId": id},
		"containers": map[string]any{"cna": map[string]any{
			"descriptions": []map[string]any{{"lang": "en", "value": description}},
			"metrics":      []map[string]any{{"cvssV3_1": map[string]any{"version": "3.1", "baseScore": score}}},
		}},
	})
	return ok(string(body))
}

func kevCatalog(ids ...string) answer {
	entries := []map[string]any{{"cveID": "CVE-2021-44228"}}
	for _, id := range ids {
		entries = append(entries, map[string]any{
			"cveID": id, "dateAdded": "2026-07-02", "knownRansomwareCampaignUse": "Known",
		})
	}
	body, _ := json.Marshal(map[string]any{"vulnerabilities": entries})
	return ok(string(body))
}

func epssScore(id, score string) answer {
	return ok(fmt.Sprintf(`{"data":[{"cve":%q,"epss":%q,"percentile":"0.5"}]}`, id, score))
}

type intel struct {
	mu      sync.Mutex
	record  answer
	records map[string]answer
	kev     answer
	epss    answer
	local   http.RoundTripper
	notice  func(*http.Request)
}

func (i *intel) set(target *answer, a answer) {
	i.mu.Lock()
	defer i.mu.Unlock()
	*target = a
}

func (i *intel) answerTo(url string) (answer, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	switch {
	case strings.HasPrefix(url, cve.CVEListEndpoint):
		if a, found := i.records[strings.TrimSuffix(path.Base(url), ".json")]; found {
			return a, true
		}
		return i.record, true
	case strings.HasPrefix(url, cve.KEVEndpoint):
		return i.kev, true
	case strings.HasPrefix(url, cve.EPSSEndpoint):
		return i.epss, true
	default:
		return answer{}, false
	}
}

func (i *intel) RoundTrip(req *http.Request) (*http.Response, error) {
	if i.notice != nil {
		i.notice(req)
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	a, found := i.answerTo(req.URL.String())
	if !found {
		if !strings.HasPrefix(req.URL.Host, "127.0.0.1:") {
			return nil, fmt.Errorf("a test tried to reach %s", req.URL.Host)
		}
		return i.local.RoundTrip(req)
	}
	return &http.Response{
		StatusCode: a.status,
		Status:     fmt.Sprintf("%d %s", a.status, http.StatusText(a.status)),
		Header:     http.Header{"Retry-After": {a.retryAfter}},
		Body:       io.NopCloser(strings.NewReader(a.body)),
		Request:    req,
	}, nil
}

type alert struct {
	Title string `json:"title"`
	IsKEV bool   `json:"is_kev"`
}

type webhook struct {
	url string

	mu       sync.Mutex
	refuse   int
	requests int
	alerts   []alert
}

func newWebhook(t *testing.T) *webhook {
	t.Helper()
	h := &webhook{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.requests++
		if h.refuse > 0 {
			h.refuse--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Items []alert `json:"items"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("webhook body: %v", err)
		}
		h.alerts = append(h.alerts, body.Items...)
	}))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

func (h *webhook) titles() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	titles := make([]string, 0, len(h.alerts))
	for _, a := range h.alerts {
		titles = append(titles, a.Title)
	}
	return titles
}

type lab struct {
	t      *testing.T
	dir    string
	dbPath string
	intel  *intel

	mu    sync.Mutex
	feeds map[string]string
}

func newLab(t *testing.T, outlets ...string) *lab {
	t.Helper()
	isolateEnvironment(t)
	l := &lab{
		t:     t,
		dir:   t.TempDir(),
		feeds: map[string]string{},
		intel: &intel{
			record: cveRecord(6.5, "a flaw"),
			kev:    kevCatalog(),
			epss:   epssScore(routerCVE, "0.01"),
			local:  http.DefaultTransport,
		},
	}
	l.dbPath = filepath.Join(l.dir, "news.db")

	http.DefaultTransport = l.intel
	t.Cleanup(func() { http.DefaultTransport = l.intel.local })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, _ = io.WriteString(w, l.feeds[r.URL.Path])
	}))
	t.Cleanup(srv.Close)

	var sources strings.Builder
	for _, outlet := range outlets {
		l.publish(outlet)
		fmt.Fprintf(&sources, "- {name: %s, url: %q, type: rss, weight: 0.9, enabled: true}\n", outlet, srv.URL+"/"+outlet)
	}
	l.write("sources.yaml", sources.String())
	l.configure("")
	set(t, &flagConfig, filepath.Join(l.dir, "config.yaml"))
	return l
}

func isolateEnvironment(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	for _, key := range []string{
		setup.EnvProvider, setup.EnvQwenURL,
		"OPENAI_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY",
	} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func set[T any](t *testing.T, flag *T, value T) {
	t.Helper()
	previous := *flag
	*flag = value
	t.Cleanup(func() { *flag = previous })
}

func (l *lab) write(name, content string) {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.dir, name), []byte(content), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) configure(yaml string) {
	l.t.Helper()
	l.write("config.yaml", fmt.Sprintf(
		"db_path: %s\nsources_path: %s\nfetch:\n  per_host_rate: 1000\n  per_host_burst: 10\n  max_retries: 0\n%s",
		l.dbPath, filepath.Join(l.dir, "sources.yaml"), yaml))
}

func (l *lab) publish(outlet string, stories ...story) {
	l.publishRaw(outlet, rssFeed(stories...))
}

func (l *lab) publishRaw(outlet, body string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.feeds["/"+outlet] = body
}

func (l *lab) run(command func(*cobra.Command, []string) error, args ...string) (string, error) {
	return l.runIn(context.Background(), command, args...)
}

func (l *lab) interruptAt(url string, command func(*cobra.Command, []string) error) (string, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	set(l.t, &l.intel.notice, func(req *http.Request) {
		if strings.HasPrefix(req.URL.String(), url) {
			cancel()
		}
	})
	return l.runIn(ctx, command)
}

func (l *lab) runIn(ctx context.Context, command func(*cobra.Command, []string) error, args ...string) (string, error) {
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetIn(strings.NewReader(""))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := command(cmd, args)
	return out.String(), err
}

func (l *lab) mustRun(command func(*cobra.Command, []string) error, args ...string) string {
	l.t.Helper()
	out, err := l.run(command, args...)
	if err != nil {
		l.t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func (l *lab) watchCycle() string {
	l.t.Helper()
	set(l.t, &watchOnce, true)
	return l.mustRun(runWatch)
}

func (l *lab) inStore(queries []string, args ...any) {
	l.t.Helper()
	db, err := sql.Open("sqlite", l.dbPath)
	if err != nil {
		l.t.Fatal(err)
	}
	defer db.Close()
	for _, query := range queries {
		if _, err := db.Exec(query, args...); err != nil {
			l.t.Fatalf("%s: %v", query, err)
		}
	}
}

func (l *lab) passHours(n int) {
	l.t.Helper()
	l.inStore([]string{
		`UPDATE articles SET fetched_at = fetched_at - ?`,
		`UPDATE articles SET published_at = published_at - ? WHERE published_at > 0`,
		`UPDATE cves SET enriched_at = enriched_at - ? WHERE enriched_at > 0`,
		`UPDATE cves SET lookup_failed_at = lookup_failed_at - ? WHERE lookup_failed_at > 0`,
		`UPDATE cves SET epss_at = epss_at - ? WHERE epss_at > 0`,
		`UPDATE cves SET epss_failed_at = epss_failed_at - ? WHERE epss_failed_at > 0`,
		`UPDATE watch_state SET started_at = started_at - ?`,
	}, n*secondsPerHour)
}
