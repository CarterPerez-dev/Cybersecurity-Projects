/*
©AngelaMos | 2026
cve_test.go

Tests for finding CVE IDs, for KEV and EPSS, and for when a client asks again

timedService answers from a list of replies, and synctest moves the clock, so a
break of a minute takes no time.

Tests:
  An ID is found once, and dropped if nobody can tell where it ends
  An unchanged KEV list is downloaded once, and one without CVEs is an error
  EPSS scores are read from strings, and a message in their place is an error
  A 503 or an answer that breaks off is asked again, a timeout is not
  A break is kept up to a minute, and beyond that NeedsBreak is true
  A lookup ends with its context, and nobody waits for the rest of an error page

Connects to:
  extract.go, kev.go, epss.go, cvelist.go, http.go (cve) - the code under test
*/

package cve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

func fileServer(t *testing.T, path string) *httptest.Server {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func jsonServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExtract(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"See CVE-2021-44228 for details"}, []string{"CVE-2021-44228"}},
		{[]string{"cve-2021-44228 lowercase"}, []string{"CVE-2021-44228"}},
		{[]string{"CVE-2021-44228 and CVE-2021-44228 again"}, []string{"CVE-2021-44228"}},
		{[]string{"CVE-2026-1 too short", "CVE-2026-12345 ok"}, []string{"CVE-2026-12345"}},
		{[]string{"CVE-2021-45046, CVE-2021-44228"}, []string{"CVE-2021-44228", "CVE-2021-45046"}},
		{[]string{"CVE-2026-1234567 has the longest number in use"}, []string{"CVE-2026-1234567"}},
		{[]string{"CVE-2026-123420260701 ran into a date"}, nil},
		{[]string{"exploit CVE-2026-1234_poc.py"}, []string{"CVE-2026-1234"}},
		{[]string{"no identifiers here"}, nil},
		{[]string{"CVE-2026-1234" + edge + "9.8"}, nil},
		{[]string{"CVE-2026-12345" + edge + "1 and CVE-2026-5678"}, []string{"CVE-2026-5678"}},
		{[]string{"cve-20" + edge + "26-1" + edge + "23" + edge + "45"}, []string{"CVE-2026-12345"}},
		{[]string{"CVE-2026-1" + edge + "23420260701"}, nil},
		{[]string{"CVE-2026-1234" + edge + ", patched"}, []string{"CVE-2026-1234"}},
	}
	for _, tc := range cases {
		if got := Extract(tc.in...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Extract(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestKEVParsesSample(t *testing.T) {
	srv := fileServer(t, "../../testdata/kev/kev-sample.json")
	c := NewKEVClient(srv.Client(), srv.URL)
	catalog, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	log4, ok := catalog.Lookup("CVE-2021-44228")
	if !ok {
		t.Fatal("Log4Shell should be in KEV")
	}
	if !log4.Ransomware {
		t.Error("Log4Shell knownRansomwareCampaignUse=Known should map to true")
	}
	unknown, ok := catalog.Lookup("CVE-2026-45659")
	if !ok || unknown.Ransomware {
		t.Error("Unknown ransomware entry should map to false")
	}
	if _, ok := catalog.Lookup("CVE-1999-0001"); ok {
		t.Error("absent CVE should not be a KEV member")
	}
}

func TestKEVReusesAnUnchangedCatalog(t *testing.T) {
	for name, validator := range map[string][2]string{
		"ETag":          {"ETag", "If-None-Match"},
		"Last-Modified": {"Last-Modified", "If-Modified-Since"},
	} {
		t.Run(name, func(t *testing.T) {
			const version = "Wed, 01 Jul 2026 00:00:00 GMT"
			downloads := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(validator[1]) == version {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				downloads++
				w.Header().Set(validator[0], version)
				_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))
			}))
			t.Cleanup(srv.Close)
			c := NewKEVClient(srv.Client(), srv.URL)
			for range 3 {
				catalog, err := c.Fetch(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := catalog.Lookup("CVE-2026-0001"); !ok {
					t.Error("the listed CVE is missing from the catalog")
				}
			}
			if downloads != 1 {
				t.Errorf("the unchanged catalog was downloaded %d times", downloads)
			}
		})
	}
}

func TestKEVRejectsAnswersWithoutACatalog(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"error document": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"error":"maintenance"}`)) },
		"error document with an empty list": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"error":"maintenance","vulnerabilities":[]}`))
		},
		"error document inside the list": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"error":"maintenance"}]}`))
		},
		"304 to a first request": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		},
	} {
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		if catalog, err := NewKEVClient(srv.Client(), srv.URL).Fetch(context.Background()); err == nil {
			t.Errorf("%s was taken for a catalog with %d entries", name, len(catalog.Entries))
		}
	}
}

func TestLookupsWaitingForTheirTurnEndWithTheContext(t *testing.T) {
	busy := rate.NewLimiter(rate.Every(time.Hour), 1)
	busy.Allow()
	list := NewCVEListClient(http.DefaultClient, "http://unused.example")
	epss := NewEPSSClient(http.DefaultClient, "http://unused.example")
	list.limiter, epss.limiter = busy, busy
	for name, fetch := range map[string]func(context.Context) error{
		"cvelistV5": func(ctx context.Context) error { _, err := list.Fetch(ctx, "CVE-2026-0001"); return err },
		"EPSS":      func(ctx context.Context) error { _, err := epss.Fetch(ctx, []string{"CVE-2026-0001"}); return err },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		err := fetch(ctx)
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() == nil {
			t.Errorf("%s: err = %v while the context says %v, want both to be the deadline", name, err, ctx.Err())
		}
		cancel()
	}
}

func TestLookupErrorsStayShort(t *testing.T) {
	ids := make([]string, EPSSBatchSize)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%04d", 1000+i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	_, refused := NewEPSSClient(srv.Client(), srv.URL).Fetch(context.Background(), ids)
	srv.Close()
	_, unreachable := NewEPSSClient(srv.Client(), srv.URL).Fetch(context.Background(), ids)
	for want, err := range map[string]error{"status 503": refused, "connection refused": unreachable} {
		if err == nil || !strings.Contains(err.Error(), want) || len(err.Error()) > 300 {
			t.Errorf("error for a request with %d ids = %v, want a short one with %q", len(ids), err, want)
		}
	}
}

func TestEPSSParsesQuotedStrings(t *testing.T) {
	srv := fileServer(t, "../../testdata/epss/CVE-2021-44228.json")
	c := NewEPSSClient(srv.Client(), srv.URL)
	scores, err := c.Fetch(context.Background(), []string{"CVE-2021-44228"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	s, ok := scores["CVE-2021-44228"]
	if !ok {
		t.Fatal("expected a score for Log4Shell")
	}
	if math.Abs(s.EPSS-0.99999) > 1e-5 {
		t.Errorf("epss = %v, want ~0.99999 (string must be ParseFloat'd, not zeroed)", s.EPSS)
	}
	if math.Abs(s.Percentile-1.0) > 1e-9 {
		t.Errorf("percentile = %v, want 1.0", s.Percentile)
	}
}

func TestEPSSRejectsAnswersWithoutScores(t *testing.T) {
	for name, body := range map[string]string{
		"error message":                    `{"error":"an API key is required"}`,
		"error message with an empty list": `{"error":"an API key is required","data":[]}`,
		"error status with an empty list":  `{"status":"error","status-code":403,"message":"an API key is required","data":[]}`,
		"error status with a score":        `{"status-code":500,"data":[{"cve":"CVE-2026-0001","epss":"0.5","percentile":"0.5"}]}`,
		"rows without scores":              `{"status-code":200,"data":[{"cve":"CVE-2026-0001","epss":"","percentile":""}]}`,
		"scores without an ID":             `{"status-code":200,"data":[{"epss":"0.5","percentile":"0.5"}]}`,
		"no list at all":                   `{"status":"OK","status-code":200}`,
	} {
		srv := jsonServer(t, body)
		if scores, err := NewEPSSClient(srv.Client(), srv.URL).Fetch(context.Background(), []string{"CVE-2026-0001"}); err == nil {
			t.Errorf("%s was taken for an answer with %d scores", name, len(scores))
		}
	}
}

func TestEPSSErrorQuotesTheMessageOfTheService(t *testing.T) {
	srv := jsonServer(t, `{"status-code":403,"message":"an API key\u001b[2J is required","data":[]}`)
	_, err := NewEPSSClient(srv.Client(), srv.URL).Fetch(context.Background(), []string{"CVE-2026-0001"})
	if err == nil || !strings.Contains(err.Error(), "status 403") || !strings.Contains(err.Error(), "an API key") {
		t.Fatalf("err = %v, want the status and the message", err)
	}
	if strings.Contains(err.Error(), "\x1b") {
		t.Errorf("the error passes a control character on to the terminal: %q", err)
	}
}

func TestEPSSKnowsNoScoreYet(t *testing.T) {
	srv := jsonServer(t, `{"status":"OK","status-code":200,"version":"1.0","access":"public","total":0,"offset":0,"limit":100,"data":[]}`)
	scores, err := NewEPSSClient(srv.Client(), srv.URL).Fetch(context.Background(), []string{"CVE-2026-0001"})
	if err != nil || len(scores) != 0 {
		t.Errorf("%d scores, %v; want none and no error", len(scores), err)
	}
}

type countingTransport struct {
	http.Transport
	requests atomic.Int32
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.requests.Add(1)
	return c.Transport.RoundTrip(req)
}

func TestStalledRecordIsRequestedOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{`))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	transport := &countingTransport{}
	impatient := &http.Client{Timeout: 50 * time.Millisecond, Transport: transport}
	list := NewCVEListClient(impatient, srv.URL)
	list.backoffBase = time.Millisecond
	if _, err := list.Fetch(context.Background(), "CVE-2026-0001"); !TimedOut(err) {
		t.Errorf("err = %v, want a timeout", err)
	}
	if got := transport.requests.Load(); got != 1 {
		t.Errorf("%d requests for a record that never arrives, want 1", got)
	}
}

func stallAfterStatus(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<html>")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestErrorStatusIsReportedWithoutWaitingForTheRestOfTheAnswer(t *testing.T) {
	const id = "CVE-2026-0001"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	unavailable, missing := stallAfterStatus(t, http.StatusServiceUnavailable), stallAfterStatus(t, http.StatusNotFound)
	list := NewCVEListClient(unavailable.Client(), unavailable.URL)
	list.backoffBase = time.Millisecond

	_, record := list.Fetch(ctx, id)
	_, scores := NewEPSSClient(unavailable.Client(), unavailable.URL).Fetch(ctx, []string{id})
	for source, err := range map[string]error{"CVE List": record, "EPSS": scores} {
		if err == nil || !strings.Contains(err.Error(), "status 503") {
			t.Errorf("%s: err = %v, want the status", source, err)
		}
	}
	if res, err := NewCVEListClient(missing.Client(), missing.URL).Fetch(ctx, id); err != nil || res.Found {
		t.Errorf("record that does not exist: %+v, %v; want not found", res, err)
	}
	if ctx.Err() != nil {
		t.Error("the clients waited for an error page that never ends")
	}
}

type reply struct {
	status     int
	retryAfter string
}

type timedService struct {
	begin   time.Time
	replies []reply
	askedAt []time.Duration
}

func (s *timedService) RoundTrip(req *http.Request) (*http.Response, error) {
	next := s.replies[min(len(s.askedAt), len(s.replies)-1)]
	s.askedAt = append(s.askedAt, time.Since(s.begin))
	return &http.Response{
		StatusCode: next.status,
		Header:     http.Header{"Retry-After": {next.retryAfter}},
		Body:       io.NopCloser(strings.NewReader(`{"cveMetadata":{"cveId":"CVE-2026-0001"}}`)),
		Request:    req,
	}, nil
}

func TestLookupGivesTheServiceBreaksOfUpToAMinute(t *testing.T) {
	const (
		found   = http.StatusOK
		missing = http.StatusNotFound
		refused = http.StatusForbidden
		busy    = http.StatusTooManyRequests
		down    = http.StatusServiceUnavailable
	)
	for name, tc := range map[string]struct {
		replies    []reply
		askedAt    string
		over       string
		failure    string
		needsBreak bool
	}{
		"no Retry-After":            {[]reply{{down, ""}}, "0s 1s 3s", "3s", "status 503", false},
		"Retry-After of zero":       {[]reply{{busy, "0"}}, "0s 1s 3s", "3s", "status 429", false},
		"Retry-After in the past":   {[]reply{{down, "Wed, 01 Jul 1998 00:00:00 GMT"}}, "0s 1s 3s", "3s", "status 503", false},
		"refused, no Retry-After":   {[]reply{{refused, ""}}, "0s", "0s", "status 403", false},
		"missing record":            {[]reply{{missing, "5"}}, "0s", "0s", "", false},
		"one second":                {[]reply{{busy, "1"}, {found, ""}}, "0s 1s", "1s", "", false},
		"one second, then another":  {[]reply{{busy, "1"}, {busy, "1"}, {found, ""}}, "0s 1s 3s", "3s", "", false},
		"refused for ten seconds":   {[]reply{{refused, "10"}, {found, ""}}, "0s 10s", "10s", "", false},
		"a minute":                  {[]reply{{busy, "60"}, {found, ""}}, "0s 1m0s", "1m0s", "", false},
		"more than a minute":        {[]reply{{busy, "61"}}, "0s", "0s", "status 429, retry after 1m1s", true},
		"one second, then forever":  {[]reply{{busy, "1"}, {busy, "Fri, 31 Dec 9999 23:59:59 GMT"}}, "0s 1s", "1s", "status 429, retry after 2562047h47m16.854775807s", true},
		"one second every time":     {[]reply{{down, "1"}}, "0s 1s 3s", "4s", "status 503, retry after 1s", false},
		"twenty seconds every time": {[]reply{{down, "20"}}, "0s 20s 40s", "1m0s", "status 503, retry after 20s", false},
		"half a minute every time":  {[]reply{{down, "30"}}, "0s 30s 1m0s", "1m0s", "status 503, retry after 30s", true},
		"a minute every time":       {[]reply{{down, "60"}}, "0s 1m0s", "1m0s", "status 503, retry after 1m0s", true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service := &timedService{begin: time.Now(), replies: tc.replies}
				list := NewCVEListClient(&http.Client{Transport: service}, "https://list.example")
				_, err := list.Fetch(t.Context(), "CVE-2026-0001")
				askedAt, over := strings.Trim(fmt.Sprint(service.askedAt), "[]"), time.Since(service.begin).String()
				if askedAt != tc.askedAt || over != tc.over {
					t.Errorf("asked after %s and returned after %s, want %s and %s", askedAt, over, tc.askedAt, tc.over)
				}
				if tc.failure == "" && err != nil || !strings.HasSuffix(fmt.Sprint(err), tc.failure) {
					t.Errorf("err = %v, want it to end with %q", err, tc.failure)
				}
				if got := NeedsBreak(err); got != tc.needsBreak {
					t.Errorf("NeedsBreak(%v) = %v, want %v", err, got, tc.needsBreak)
				}
			})
		})
	}
}

func TestLookupThatWaitsForABreakEndsWithTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 10 * time.Second
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		service := &timedService{begin: time.Now(), replies: []reply{{http.StatusTooManyRequests, "30"}}}
		_, err := NewCVEListClient(&http.Client{Transport: service}, "https://list.example").Fetch(ctx, "CVE-2026-0001")
		if waited := time.Since(service.begin); !errors.Is(err, context.DeadlineExceeded) || waited != budget {
			t.Errorf("err = %v after %s, want the deadline after %s", err, waited, budget)
		}
	})
}

func TestOversizedAnswerIsNamedAndRequestedOnce(t *testing.T) {
	srv := jsonServer(t, `{"cveMetadata":{"cveId":"CVE-2026-0001"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"`+
		strings.Repeat("a", maxJSONBytes)+`"}]}}}`)
	transport := &countingTransport{}
	client := &http.Client{Transport: transport}
	list := NewCVEListClient(client, srv.URL)
	list.backoffBase = time.Millisecond
	_, err := list.Fetch(context.Background(), "CVE-2026-0001")
	if err == nil || !strings.Contains(err.Error(), "larger than 32 MiB") {
		t.Errorf("err = %v, want the size as the reason", err)
	}
	if got := transport.requests.Load(); got != 1 {
		t.Errorf("%d requests for an answer that is too large, want 1", got)
	}
}

func TestOnlyARecordThatBrokeOffIsRequestedAgain(t *testing.T) {
	for body, want := range map[string]int32{
		"Service moved":           1,
		"<html>Sign in</html>":    1,
		`"no such record"`:        1,
		`[]`:                      1,
		`{"cveMetadata":{"cveId"`: cvelistMaxRetries + 1,
		"":                        cvelistMaxRetries + 1,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		transport := &countingTransport{}
		list := NewCVEListClient(&http.Client{Transport: transport}, srv.URL)
		list.backoffBase = time.Millisecond
		if _, err := list.Fetch(context.Background(), "CVE-2026-0001"); err == nil {
			t.Errorf("%q was taken for a record", body)
		}
		if got := transport.requests.Load(); got != want {
			t.Errorf("%d requests after the answer %q, want %d", got, body, want)
		}
	}
}

func TestRecordIsRequestedAgainAfterA503(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0001"}}`))
	}))
	t.Cleanup(srv.Close)
	c := NewCVEListClient(srv.Client(), srv.URL)
	c.backoffBase = time.Millisecond
	if _, err := c.Fetch(context.Background(), "CVE-2026-0001"); err != nil {
		t.Fatalf("Fetch after retry: %v", err)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2 (one 503, one 200)", calls)
	}
}
