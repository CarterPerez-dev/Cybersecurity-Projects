/*
©AngelaMos | 2026
ingest_test.go

Tests for reading feeds from a local server into a real store

serveOnce answers 304 after one download, serveInTurn has a document per run.

Tests:
  A second run stores nothing twice, and an unchanged feed is not downloaded
  A feed that could not be stored, or has a new address, is read in full
  Nothing is stored after an interrupt or once the time of a source is up
  Items without a link are counted, and a bad source stops no other
  Bulletins on one page are separate articles, together or one at a time
  A date in the future becomes the fetch time, and markup changes no CVE ID

Connects to:
  ingest.go - the code under test
  fetch.go, parse.go, normalize.go, extract.go, store.go - take part as well
*/

package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const fixture = "../../testdata/feeds/thehackernews.xml"

func loadFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ingest.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newClient() *fetch.Client {
	return fetch.New(fetch.Options{
		UserAgent:    "nadezhda-test/1.0",
		PerHostRate:  1e6,
		PerHostBurst: 1,
		Timeout:      5 * time.Second,
		MaxRetries:   2,
	})
}

func target(url string) []source.Source {
	return []source.Source{{
		Name: "test", Title: "Test Feed", URL: url,
		Type: source.KindRSS, Weight: 1.0, Tags: []string{"news"}, Enabled: true,
	}}
}

func TestRunIngestsAndDedups(t *testing.T) {
	body := loadFixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	st := newStore(t)
	cfg := config.Default()
	targets := target(srv.URL + "/feed")
	now := time.Unix(1_800_000_000, 0)

	first, err := Run(context.Background(), newClient(), st, cfg, targets, now)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	r0 := first.Results[0]
	if r0.Err != nil {
		t.Fatalf("source error: %v", r0.Err)
	}
	if r0.New != 3 || r0.Parsed != 3 {
		t.Fatalf("first run: parsed=%d new=%d, want 3/3", r0.Parsed, r0.New)
	}

	count, err := st.CountArticles()
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("stored articles = %d, want 3", count)
	}

	var title, canonical, contentHash, titleHash string
	if err := st.DB().QueryRow(
		`SELECT title, canonical_url, content_hash, title_hash FROM articles LIMIT 1`,
	).Scan(&title, &canonical, &contentHash, &titleHash); err != nil {
		t.Fatal(err)
	}
	if contentHash != normalize.ContentHash(canonical) {
		t.Errorf("content_hash = %q, want sha256(canonical)", contentHash)
	}
	if titleHash != normalize.TitleHash(normalize.NormalizeTitle(title)) {
		t.Errorf("title_hash = %q, want sha256(normalized title)", titleHash)
	}

	second, err := Run(context.Background(), newClient(), st, cfg, targets, now)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	r1 := second.Results[0]
	if r1.New != 0 || r1.Duplicates != 3 {
		t.Fatalf("second run: new=%d dup=%d, want 0/3", r1.New, r1.Duplicates)
	}

	count, _ = st.CountArticles()
	if count != 3 {
		t.Fatalf("after re-run stored = %d, want 3 (idempotent)", count)
	}
}

func TestRunConditionalNotModified(t *testing.T) {
	body := loadFixture(t)
	const etag = `"abc123"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	st := newStore(t)
	cfg := config.Default()
	targets := target(srv.URL + "/feed")
	now := time.Unix(1_800_000_000, 0)

	first, err := Run(context.Background(), newClient(), st, cfg, targets, now)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.Results[0].New != 3 {
		t.Fatalf("first run new = %d, want 3", first.Results[0].New)
	}
	var storedETag string
	if err := st.DB().QueryRow(`SELECT etag FROM fetch_state LIMIT 1`).Scan(&storedETag); err != nil {
		t.Fatal(err)
	}
	if storedETag != etag {
		t.Errorf("persisted etag = %q, want %q", storedETag, etag)
	}

	second, err := Run(context.Background(), newClient(), st, cfg, targets, now)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	r := second.Results[0]
	if !r.NotModified {
		t.Errorf("expected NotModified on second run, got %+v", r)
	}
	if r.New != 0 {
		t.Errorf("new = %d on 304, want 0", r.New)
	}
}

func document(items ...string) string {
	return `<?xml version="1.0"?><rss version="2.0"><channel><title>f</title>` + strings.Join(items, "") + `</channel></rss>`
}

func serveOnce(t *testing.T, items ...string) []source.Source {
	t.Helper()
	const etag = `"v1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = io.WriteString(w, document(items...))
	}))
	t.Cleanup(srv.Close)
	return target(srv.URL + "/feed")
}

func serveInTurn(t *testing.T, documents ...string) []source.Source {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, documents[0])
		documents = documents[1:]
	}))
	t.Cleanup(srv.Close)
	return target(srv.URL + "/feed")
}

func item(link, body string) string {
	return titled("Advisory", link, body)
}

func titled(title, link, body string) string {
	return fmt.Sprintf(`<item><title>%s</title><link>%s</link><description><![CDATA[%s]]></description></item>`, title, link, body)
}

func runOnce(t *testing.T, st *store.Store, targets []source.Source) SourceResult {
	t.Helper()
	summary, err := Run(context.Background(), newClient(), st, config.Default(), targets, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return summary.Results[0]
}

func linkedCVEs(t *testing.T, st *store.Store) string {
	t.Helper()
	var ids string
	if err := st.DB().QueryRow(`SELECT COALESCE(GROUP_CONCAT(cve_id), '') FROM article_cves`).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestFeedIsReadAgainAfterAFailedWrite(t *testing.T) {
	for _, table := range []string{"articles", "article_cves"} {
		t.Run(table, func(t *testing.T) {
			st := newStore(t)
			targets := serveOnce(t, item("https://a.example/1", "CVE-2026-1234"), item("https://a.example/2", ""))
			if _, err := st.DB().Exec(`CREATE TRIGGER disk_full BEFORE INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			if r := runOnce(t, st, targets); r.Err == nil || !strings.Contains(r.Err.Error(), "disk full") {
				t.Errorf("result = %+v, want the reason the feed could not be stored", r)
			}
			if _, err := st.DB().Exec(`DROP TRIGGER disk_full`); err != nil {
				t.Fatal(err)
			}
			if r := runOnce(t, st, targets); r.Err != nil || r.New != 2 || r.CVEs != 1 {
				t.Errorf("result = %+v, want both articles and the CVE once the disk has room", r)
			}
			if got := linkedCVEs(t, st); got != "CVE-2026-1234" {
				t.Errorf("linked CVEs = %q", got)
			}
		})
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type download struct {
	io.Reader
	finished func()
}

func (d download) Close() error {
	d.finished()
	return nil
}

func answerFeeds(t *testing.T, feed string, finished func(request context.Context)) {
	t.Helper()
	network := http.DefaultTransport
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		body := download{strings.NewReader(feed), func() { finished(req.Context()) }}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, Request: req}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = network })
}

func TestDownloadedFeedIsNotStoredOnceItsTimeIsUp(t *testing.T) {
	for _, tc := range []struct {
		name          string
		afterDownload func(request context.Context, interrupt func())
		want          error
	}{
		{"interrupted", func(_ context.Context, interrupt func()) { interrupt() }, context.Canceled},
		{"source timeout", func(request context.Context, _ func()) { <-request.Done() }, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, interrupt := context.WithCancel(t.Context())
				defer interrupt()
				answerFeeds(t, document(item("https://a.example/1", "CVE-2026-1234")), func(request context.Context) {
					tc.afterDownload(request, interrupt)
				})
				cfg := config.Default()
				cfg.Fetch.SourceTimeoutSeconds = 1
				st := newStore(t)
				summary, err := Run(ctx, newClient(), st, cfg, target("https://a.example/feed"), time.Unix(1_800_000_000, 0))
				if err != nil {
					t.Fatal(err)
				}
				if r := summary.Results[0]; r.Parsed != 1 || !errors.Is(r.Err, tc.want) {
					t.Errorf("result = %+v, want a downloaded feed that failed with %q", r, tc.want)
				}
				if stored := storedURLs(t, st); len(stored) > 0 {
					t.Errorf("stored %q after the end of the context", stored)
				}
			})
		})
	}
}

func TestItemsWithoutAUsableLinkDoNotHoldTheFeedBack(t *testing.T) {
	st := newStore(t)
	targets := serveOnce(t, item("", ""), item("/relative", ""), item("https://a.example/1", ""))
	if r := runOnce(t, st, targets); r.Err != nil || r.New != 1 || r.ItemErrors != 2 {
		t.Errorf("result = %+v, want 1 new and 2 item errors", r)
	}
	if r := runOnce(t, st, targets); !r.NotModified {
		t.Errorf("result = %+v, want the unchanged feed to answer 304", r)
	}
}

func storedURLs(t *testing.T, st *store.Store) []string {
	t.Helper()
	articles, err := st.ListArticles(store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	urls := make([]string, 0, len(articles))
	for _, a := range articles {
		urls = append(urls, a.CanonicalURL)
	}
	slices.Sort(urls)
	return urls
}

func TestBulletinsOnOnePageAreSeparateArticles(t *testing.T) {
	st := newStore(t)
	bulletins := document(
		item("https://v.example/bulletins/#2026-031", "CVE-2026-3101"),
		item("https://v.example/bulletins?utm_source=rss#2026-030", "CVE-2026-3001"),
		item("https://v.example/bulletins", "CVE-2026-2901"),
	)
	targets := serveInTurn(t, bulletins, bulletins)
	if r := runOnce(t, st, targets); r.New != 3 || r.CVEs != 3 {
		t.Errorf("result = %+v, want three articles with one CVE each", r)
	}
	want := []string{"https://v.example/bulletins", "https://v.example/bulletins#2026-030", "https://v.example/bulletins#2026-031"}
	if got := storedURLs(t, st); !slices.Equal(got, want) {
		t.Errorf("stored %q, want %q", got, want)
	}
	if r := runOnce(t, st, targets); r.New != 0 || r.Duplicates != 3 {
		t.Errorf("result = %+v, want the same feed to bring nothing new", r)
	}
}

func TestBulletinsThatAppearOneAtATimeAreSeparateArticles(t *testing.T) {
	bulletin := func(page, anchor, cveID string) string {
		return titled("Bulletin "+cveID, "https://v.example/"+page+"#"+anchor, cveID)
	}
	a, b, c := bulletin("list", "a", "CVE-2026-1001"), bulletin("list", "b", "CVE-2026-1002"), bulletin("list", "c", "CVE-2026-1003")
	d, e := bulletin("archive", "d", "CVE-2026-2001"), bulletin("archive", "e", "CVE-2026-2002")
	steps := []struct {
		name  string
		items []string
		fresh int
	}{
		{"the first bulletin of a page", []string{a}, 1},
		{"only the second one", []string{b}, 1},
		{"the second one again", []string{b}, 0},
		{"the first one again", []string{a}, 0},
		{"the third one next to the second", []string{c, b}, 1},
		{"only the third one", []string{c}, 0},
		{"two bulletins of another page", []string{d, e}, 2},
		{"only one of them", []string{e}, 0},
	}
	documents := make([]string, len(steps))
	for i, step := range steps {
		documents[i] = document(step.items...)
	}
	st := newStore(t)
	targets := serveInTurn(t, documents...)
	for _, step := range steps {
		if r := runOnce(t, st, targets); r.Err != nil || r.New != step.fresh || r.Duplicates != len(step.items)-step.fresh {
			t.Errorf("%s: result = %+v, want %d new", step.name, r, step.fresh)
		}
	}
	if got, want := linkedCVEs(t, st), "CVE-2026-1001,CVE-2026-1002,CVE-2026-1003,CVE-2026-2001,CVE-2026-2002"; got != want {
		t.Errorf("linked CVEs = %q, want %q", got, want)
	}
}

func TestAnAnchorAloneDoesNotMakeAnotherArticle(t *testing.T) {
	st := newStore(t)
	targets := serveInTurn(t,
		document(item("https://a.example/story#comments", ""), item("https://a.example/other#comments", ""), item("https://a.example/plain", "")),
		document(item("https://a.example/story", ""), item("https://a.example/other#respond", ""), titled("A new headline", "https://a.example/plain", "")),
	)
	runOnce(t, st, targets)
	if r := runOnce(t, st, targets); r.New != 0 || r.Duplicates != 3 {
		t.Errorf("result = %+v, want every link to lead to its stored article", r)
	}
}

func TestFutureDateIsStoredAsTheFetchTime(t *testing.T) {
	dated := func(link string, published time.Time) string {
		return fmt.Sprintf(`<item><title>Advisory</title><link>%s</link><pubDate>%s</pubDate></item>`, link, published.Format(time.RFC1123Z))
	}
	fetched := time.Unix(1_800_000_000, 0)
	past := fetched.Add(-2 * time.Hour)
	st := newStore(t)
	runOnce(t, st, serveOnce(t,
		dated("https://a.example/mistyped-year", fetched.AddDate(1, 0, 0)),
		dated("https://a.example/past", past),
	))
	articles, err := st.ListArticles(store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(articles) != 2 || articles[0].PublishedAt != fetched.Unix() || articles[1].PublishedAt != past.Unix() {
		t.Errorf("articles = %+v, want publish times %d and %d", articles, fetched.Unix(), past.Unix())
	}
}

func TestChangedSourceURLIsReadInFull(t *testing.T) {
	const siteWide = `"site-v1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == siteWide {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", siteWide)
		_, _ = io.WriteString(w, document(item("https://a.example"+r.URL.Path, "")))
	}))
	t.Cleanup(srv.Close)

	st := newStore(t)
	for _, step := range []struct {
		name, path string
		want       SourceResult
	}{
		{"first read", "/feed", SourceResult{Name: "test", Parsed: 1, New: 1}},
		{"same address again", "/feed", SourceResult{Name: "test", NotModified: true}},
		{"another feed of the same site", "/security", SourceResult{Name: "test", Parsed: 1, New: 1}},
	} {
		if got := runOnce(t, st, target(srv.URL+step.path)); got != step.want {
			t.Errorf("%s: result = %+v, want %+v", step.name, got, step.want)
		}
	}
}

func TestMarkupDoesNotChangeTheCVE(t *testing.T) {
	cases := []struct{ body, want string }{
		{"<table><tr><td>CVE-2026-1234</td><td>9.8</td></tr></table>", "CVE-2026-1234"},
		{"CVE-2026-<b>1234</b> is exploited", "CVE-2026-1234"},
		{"<span>CVE-2026-12</span><span>34</span>", "CVE-2026-1234"},
		{"<a href='/x'>CVE-2026-1234</a><a href='/y'>CVE-2026-5678</a>", "CVE-2026-1234 CVE-2026-5678"},
		{"<span>CVE-2026-1234</span><span>9.8</span>", ""},
		{"<a href='/x'>CVE-2026-2222</a><a href='#fn1'>1</a>", ""},
	}
	items := make([]string, len(cases))
	for i, tc := range cases {
		items[i] = item(fmt.Sprintf("https://a.example/%d", i), tc.body)
	}
	st := newStore(t)
	runOnce(t, st, serveOnce(t, items...))
	linked, err := st.ArticleCVEMap()
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		if got := strings.Join(linked[int64(i+1)], " "); got != tc.want {
			t.Errorf("%s is linked to %q, want %q", tc.body, got, tc.want)
		}
	}
}

func TestStoredTextCanBeSearchedForANumberThatMarkupSplits(t *testing.T) {
	const text = "<![CDATA[<b>CVE-2026-12</b>34 is exploited]]>"
	st := newStore(t)
	runOnce(t, st, serveOnce(t, `<item><link>https://a.example/1</link><description>`+text+`</description>
		<content:encoded xmlns:content="http://purl.org/rss/1.0/modules/content/">`+text+`</content:encoded></item>`))
	var summary, body string
	if err := st.DB().QueryRow(`SELECT summary, body FROM articles`).Scan(&summary, &body); err != nil {
		t.Fatal(err)
	}
	if want := "CVE-2026-1234 is exploited"; summary != want || body != want {
		t.Errorf("stored summary %q and body %q, want %q for both", summary, body, want)
	}
}

func TestOneOddItemDoesNotStopTheOtherSources(t *testing.T) {
	odd := serveOnce(t, item("https://a.example/1", "<p>Numbers</p><svg><template><rect/></template></svg>"))
	healthy := serveOnce(t, item("https://b.example/1", "CVE-2026-1234"))
	healthy[0].Name = "healthy"
	st := newStore(t)
	summary, err := Run(t.Context(), newClient(), st, config.Default(), append(odd, healthy...), time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if stored, _, failed := summary.Totals(); stored != 2 || failed != 0 {
		t.Errorf("results = %+v, want one new article from each source", summary.Results)
	}
}

func TestRunFailsSoftOnBadSource(t *testing.T) {
	body := loadFixture(t)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()

	st := newStore(t)
	cfg := config.Default()
	targets := []source.Source{
		{Name: "bad", URL: bad.URL + "/feed", Type: source.KindRSS, Weight: 1, Enabled: true},
		{Name: "good", URL: good.URL + "/feed", Type: source.KindRSS, Weight: 1, Enabled: true},
	}
	now := time.Unix(1_800_000_000, 0)

	summary, err := Run(context.Background(), newClient(), st, cfg, targets, now)
	if err != nil {
		t.Fatalf("Run returned error, should fail soft: %v", err)
	}
	byName := map[string]SourceResult{}
	for _, r := range summary.Results {
		byName[r.Name] = r
	}
	if byName["bad"].Err == nil {
		t.Error("bad source should record an error")
	}
	if byName["good"].New != 3 {
		t.Errorf("good source new = %d, want 3 (bad source must not abort run)", byName["good"].New)
	}
}
