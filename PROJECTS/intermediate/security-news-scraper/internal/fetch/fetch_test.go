/*
©AngelaMos | 2026
fetch_test.go

Tests for conditional requests, retries, and robots.txt

synctest moves the clock where a test waits for a break, so a minute takes no
time.

Tests:
  The ETag of an answer is returned, and a 304 keeps it
  A 429, a server error, and a body that breaks off are asked for again
  A client error and a timeout are not
  Retry-After is read as seconds or as a date, and kept up to a minute
  Nobody waits for the rest of an error page
  Fetch never reads robots.txt, and Allowed obeys it

Connects to:
  fetch.go, robots.go - the code under test
*/

package fetch

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func testClient() *Client {
	c := New(Options{
		UserAgent:    "nadezhda-test/1.0",
		PerHostRate:  1e6,
		PerHostBurst: 1,
		Timeout:      5 * time.Second,
		MaxRetries:   3,
	})
	c.backoffBase = time.Millisecond
	return c
}

func TestFetchOKCapturesValidators(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerETag, `"v1"`)
		w.Header().Set(headerLastModified, "Wed, 01 Jul 2026 00:00:00 GMT")
		_, _ = w.Write([]byte("<rss></rss>"))
	}))
	defer srv.Close()

	res, err := testClient().Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Errorf("status = %d, want 200", res.Status)
	}
	if string(res.Body) != "<rss></rss>" {
		t.Errorf("body = %q", res.Body)
	}
	if res.ETag != `"v1"` {
		t.Errorf("etag = %q, want \"v1\"", res.ETag)
	}
	if res.LastModified == "" {
		t.Error("last-modified not captured")
	}
}

func TestFetchConditionalGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerIfNoneMatch) == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set(headerETag, `"v1"`)
		_, _ = w.Write([]byte("body"))
	}))
	defer srv.Close()

	c := testClient()
	first, err := c.Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err != nil || first.Status != http.StatusOK {
		t.Fatalf("first fetch: status=%d err=%v", first.Status, err)
	}

	second, err := c.Fetch(context.Background(), Request{URL: srv.URL + "/feed", ETag: first.ETag})
	if err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if !second.NotModified {
		t.Error("expected NotModified on matching ETag")
	}
	if second.ETag != `"v1"` {
		t.Errorf("304 should retain etag, got %q", second.ETag)
	}
}

func TestFetchRetriesServerError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := testClient().Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(res.Body) != "ok" {
		t.Errorf("body = %q, want ok", res.Body)
	}
	if calls.Load() != 2 {
		t.Errorf("calls = %d, want 2 (one 500, one 200)", calls.Load())
	}
}

func TestFetchDoesNotRetryClientError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := testClient().Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err == nil {
		t.Fatal("expected error on 404")
	}
	if calls.Load() != 1 {
		t.Errorf("calls = %d, want 1 (no retry on 4xx)", calls.Load())
	}
}

func TestFetch429IsRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := testClient().Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(res.Body) != "ok" || calls.Load() != 2 {
		t.Errorf("body=%q calls=%d, want ok/2", res.Body, calls.Load())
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

func stallAfter(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body != "" {
			_, _ = io.WriteString(w, body)
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func stallInHandshake(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return "https://" + listener.Addr().String()
}

func TestTimeoutIsNotRetried(t *testing.T) {
	const patience = 50 * time.Millisecond
	for _, tc := range []struct {
		name      string
		url       string
		client    time.Duration
		handshake time.Duration
	}{
		{"no answer", stallAfter(t, ""), patience, 0},
		{"stalled body", stallAfter(t, "<rss>"), patience, 0},
		{"stalled TLS handshake", stallInHandshake(t), 100 * patience, patience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &countingTransport{Transport: http.Transport{TLSHandshakeTimeout: tc.handshake}}
			c := testClient()
			c.http.Timeout = tc.client
			c.http.Transport = transport
			_, err := c.Fetch(context.Background(), Request{URL: tc.url})
			if err == nil {
				t.Fatal("no error from a server that never finishes")
			}
			if got := transport.requests.Load(); got != 1 {
				t.Errorf("%d requests, want 1: %v", got, err)
			}
		})
	}
}

func TestErrorStatusIsRetriedWithoutWaitingForTheRestOfTheAnswer(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) > 1 {
			_, _ = io.WriteString(w, "<rss>")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "<html>")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c := testClient()
	c.http.Timeout = 0
	res, err := c.Fetch(ctx, Request{URL: srv.URL})
	if err != nil || string(res.Body) != "<rss>" {
		t.Errorf("body = %q, %v; want the feed from the second request", res.Body, err)
	}
}

func TestBrokenBodyIsRetried(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
		}
		_, _ = io.WriteString(w, "<rss>")
	}))
	defer srv.Close()
	res, err := testClient().Fetch(context.Background(), Request{URL: srv.URL})
	if err != nil || string(res.Body) != "<rss>" || requests.Load() != 2 {
		t.Errorf("body = %q, %v after %d requests; want the second one to succeed", res.Body, err, requests.Load())
	}
}

func TestRetryAfterParsing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		date := func(ahead time.Duration) string { return time.Now().Add(ahead).UTC().Format(http.TimeFormat) }
		cases := []struct {
			header string
			want   time.Duration
		}{
			{"", 0},
			{"5", 5 * time.Second},
			{"0", 0},
			{"-3", 0},
			{"9999", 9999 * time.Second},
			{"99999999999999", math.MaxInt32 * time.Second},
			{"-99999999999999", 0},
			{"garbage", 0},
			{date(2 * time.Hour), 2 * time.Hour},
			{date(-time.Minute), 0},
		}
		for _, tc := range cases {
			if got := RetryAfter(http.Header{headerRetryAfter: {tc.header}}); got != tc.want {
				t.Errorf("RetryAfter(%q) = %s, want %s", tc.header, got, tc.want)
			}
		}
	})
}

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) { return t(req) }

func TestRetryWaitsAsLongAsTheServerAsksButAtMostAMinute(t *testing.T) {
	for asked, want := range map[string]time.Duration{
		"20":   20 * time.Second,
		"3600": time.Minute,
	} {
		synctest.Test(t, func(t *testing.T) {
			begin := time.Now()
			c := testClient()
			c.http.Transport = transport(func(req *http.Request) (*http.Response, error) {
				resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}
				if time.Since(begin) == 0 {
					resp.StatusCode = http.StatusTooManyRequests
					resp.Header.Set(headerRetryAfter, asked)
				}
				return resp, nil
			})
			_, err := c.Fetch(t.Context(), Request{URL: "https://news.example/feed"})
			if waited := time.Since(begin); err != nil || waited != want {
				t.Errorf("Retry-After %s: the retry came after %s, %v; want it after %s", asked, waited, err, want)
			}
		})
	}
}

func TestFeedFetchIgnoresRobots(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == robotsPath {
			t.Error("Fetch must not request robots.txt on the feed path")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
			return
		}
		_, _ = w.Write([]byte("feed body"))
	}))
	defer srv.Close()

	res, err := testClient().Fetch(context.Background(), Request{URL: srv.URL + "/feed"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(res.Body) != "feed body" {
		t.Errorf("body = %q, want feed body", res.Body)
	}
}

func TestAllowedRespectsDisallow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == robotsPath {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /article\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ok, err := testClient().Allowed(context.Background(), srv.URL+"/article/123")
	if err != nil {
		t.Fatalf("Allowed: %v", err)
	}
	if ok {
		t.Error("expected disallowed for /article path")
	}
}

func TestAllowedPermitsOtherPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == robotsPath {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ok, err := testClient().Allowed(context.Background(), srv.URL+"/article/123")
	if err != nil {
		t.Fatalf("Allowed: %v", err)
	}
	if !ok {
		t.Error("expected allowed for non-admin path")
	}
}
