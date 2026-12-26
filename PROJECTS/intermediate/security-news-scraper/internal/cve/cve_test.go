// ©AngelaMos | 2026
// cve_test.go

package cve

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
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

func TestNVDParsesLog4Shell(t *testing.T) {
	srv := fileServer(t, "../../testdata/nvd/CVE-2021-44228.json")
	c := NewNVDClient(srv.Client(), srv.URL, "")

	res, err := c.Fetch(context.Background(), "CVE-2021-44228")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !res.Found {
		t.Fatal("expected Found")
	}
	if res.CVSSScore == nil || *res.CVSSScore != 10.0 {
		t.Errorf("cvss score = %v, want 10.0", res.CVSSScore)
	}
	if res.CVSSSeverity != "CRITICAL" {
		t.Errorf("severity = %q, want CRITICAL", res.CVSSSeverity)
	}
	if res.CVSSVersion != "3.1" {
		t.Errorf("version = %q, want 3.1", res.CVSSVersion)
	}
	if res.CWE != "CWE-20" {
		t.Errorf("cwe = %q, want CWE-20", res.CWE)
	}
	if res.Description == "" {
		t.Error("description empty")
	}
}

func TestNVDNotFound(t *testing.T) {
	srv := jsonServer(t, `{"totalResults":0,"vulnerabilities":[]}`)
	c := NewNVDClient(srv.Client(), srv.URL, "")
	res, err := c.Fetch(context.Background(), "CVE-2099-99999")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.Found {
		t.Error("expected not found for totalResults 0")
	}
}

func TestNVDPrecedencePrefersV40(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{
		"id":"CVE-2026-1","descriptions":[{"lang":"en","value":"d"}],
		"metrics":{
			"cvssMetricV40":[{"cvssData":{"version":"4.0","baseScore":9.3,"baseSeverity":"CRITICAL","vectorString":"CVSS:4.0/x"}}],
			"cvssMetricV31":[{"cvssData":{"version":"3.1","baseScore":7.5,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/y"}}]
		}}}]}`
	srv := jsonServer(t, body)
	c := NewNVDClient(srv.Client(), srv.URL, "")
	res, err := c.Fetch(context.Background(), "CVE-2026-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.CVSSVersion != "4.0" || res.CVSSScore == nil || *res.CVSSScore != 9.3 {
		t.Errorf("expected v4.0/9.3, got %s/%v", res.CVSSVersion, res.CVSSScore)
	}
}

func TestNVDV2SeverityFromMetricLevel(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{
		"id":"CVE-2005-1","descriptions":[{"lang":"en","value":"d"}],
		"metrics":{"cvssMetricV2":[{"baseSeverity":"HIGH","cvssData":{"version":"2.0","baseScore":7.5,"vectorString":"AV:N"}}]}
		}}]}`
	srv := jsonServer(t, body)
	c := NewNVDClient(srv.Client(), srv.URL, "")
	res, err := c.Fetch(context.Background(), "CVE-2005-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.CVSSVersion != "2.0" || res.CVSSSeverity != "HIGH" {
		t.Errorf("v2 severity should fall back to metric level, got %s/%q", res.CVSSVersion, res.CVSSSeverity)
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
	nvd := NewNVDClient(http.DefaultClient, "http://unused.example", "")
	epss := NewEPSSClient(http.DefaultClient, "http://unused.example")
	list.limiter, nvd.limiter, epss.limiter = busy, busy, busy
	for name, fetch := range map[string]func(context.Context) error{
		"cvelistV5": func(ctx context.Context) error { _, err := list.Fetch(ctx, "CVE-2026-0001"); return err },
		"NVD":       func(ctx context.Context) error { _, err := nvd.Fetch(ctx, "CVE-2026-0001"); return err },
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
	nvd := NewNVDClient(impatient, srv.URL, "key")
	list.backoffBase, nvd.backoffBase = time.Millisecond, time.Millisecond
	for name, source := range map[string]CVESource{"cvelistV5": list, "NVD": nvd} {
		transport.requests.Store(0)
		if _, err := source.Fetch(context.Background(), "CVE-2026-0001"); !TimedOut(err) {
			t.Errorf("%s: err = %v, want a timeout", name, err)
		}
		if got := transport.requests.Load(); got != 1 {
			t.Errorf("%s: %d requests for a record that never arrives, want 1", name, got)
		}
	}
}

func TestNVDRetriesOn503(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	t.Cleanup(srv.Close)
	c := NewNVDClient(srv.Client(), srv.URL, "")
	c.limiter = rate.NewLimiter(rate.Inf, 1)
	c.backoffBase = time.Millisecond
	if _, err := c.Fetch(context.Background(), "CVE-2026-1"); err != nil {
		t.Fatalf("Fetch after retry: %v", err)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2 (one 503, one 200)", calls)
	}
}
