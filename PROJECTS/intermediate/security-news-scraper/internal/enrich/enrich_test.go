// ©AngelaMos | 2026
// enrich_test.go

package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const (
	cacheTTLHours    = 24
	negativeTTLHours = 3
)

var start = time.Unix(1_800_000_000, 0)

func fileServer(t *testing.T, path string) *httptest.Server {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newStore(t *testing.T, cves ...string) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "enrich.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	src, err := st.UpsertSource(store.SourceInput{Name: "a", URL: "https://a/f", Type: "rss"})
	if err != nil {
		t.Fatal(err)
	}
	article := store.FeedItem{Article: store.Article{SourceID: src, CanonicalURL: "https://a/1"}, CVEs: cves}
	if _, err := st.StoreFeed(t.Context(), src, []store.FeedItem{article}, store.FetchState{}); err != nil {
		t.Fatal(err)
	}
	return st
}

type sources struct {
	clients      Clients
	down         map[string]bool
	records      map[string]string
	kev          []string
	kevDate      string
	epss         map[string]string
	batches      []int
	refusedBatch int
}

func newSources(t *testing.T) *sources {
	t.Helper()
	s := &sources{down: map[string]bool{}, records: map[string]string{}, kevDate: "2026-07-01", epss: map[string]string{}}
	serve := func(name string, answer func(r *http.Request) (string, bool)) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, found := answer(r)
			switch {
			case s.down[name]:
				w.WriteHeader(http.StatusForbidden)
			case !found:
				w.WriteHeader(http.StatusNotFound)
			default:
				_, _ = io.WriteString(w, body)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	record := serve("record", func(r *http.Request) (string, bool) {
		body, found := s.records[strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")]
		return body, found
	})
	kev := serve("kev", func(*http.Request) (string, bool) {
		entries := make([]map[string]string, 0, len(s.kev))
		for _, id := range s.kev {
			entries = append(entries, map[string]string{"cveID": id, "dateAdded": s.kevDate})
		}
		body, _ := json.Marshal(map[string]any{"vulnerabilities": entries})
		return string(body), true
	})
	epss := serve("epss", func(r *http.Request) (string, bool) {
		ids := strings.Split(r.URL.Query().Get("cve"), ",")
		s.batches = append(s.batches, len(ids))
		if len(s.batches) == s.refusedBatch {
			return "", false
		}
		var data []map[string]string
		for _, id := range ids {
			if score, found := s.epss[id]; found {
				data = append(data, map[string]string{"cve": id, "epss": score, "percentile": "0.9"})
			}
		}
		body, _ := json.Marshal(map[string]any{"data": data})
		return string(body), true
	})
	s.clients = Clients{
		Core: cve.NewCVEListClient(record.Client(), record.URL),
		KEV:  cve.NewKEVClient(kev.Client(), kev.URL),
		EPSS: cve.NewEPSSClient(epss.Client(), epss.URL),
	}
	return s
}

func record(description string) string {
	return fmt.Sprintf(`{"containers":{"cna":{"descriptions":[{"lang":"en","value":%q}],"metrics":[{"cvssV3_1":{"version":"3.1","baseScore":9.8}}]}}}`, description)
}

func runAfter(t *testing.T, st *store.Store, s *sources, hours int) Stats {
	t.Helper()
	stats, err := Run(context.Background(), st, s.clients, start.Add(time.Duration(hours)*time.Hour), cacheTTLHours, negativeTTLHours)
	if err != nil {
		t.Fatalf("Run after %dh: %v", hours, err)
	}
	return stats
}

func getCVE(t *testing.T, st *store.Store, id string) store.CVE {
	t.Helper()
	c, err := st.GetCVE(id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRunEnrichesLog4Shell(t *testing.T) {
	nvd := fileServer(t, "../../testdata/nvd/CVE-2021-44228.json")
	kev := fileServer(t, "../../testdata/kev/kev-sample.json")
	epss := fileServer(t, "../../testdata/epss/CVE-2021-44228.json")

	st := newStore(t, "CVE-2021-44228")
	clients := Clients{
		Core: cve.NewNVDClient(nvd.Client(), nvd.URL, ""),
		KEV:  cve.NewKEVClient(kev.Client(), kev.URL),
		EPSS: cve.NewEPSSClient(epss.Client(), epss.URL),
	}

	stats, err := Run(context.Background(), st, clients, start, cacheTTLHours, negativeTTLHours)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Enriched != 1 || stats.KEVHits != 1 {
		t.Fatalf("stats = %+v, want Enriched:1 KEVHits:1", stats)
	}

	c := getCVE(t, st, "CVE-2021-44228")
	if c.CVSSScore == nil || *c.CVSSScore != 10.0 || c.CVSSSeverity != "CRITICAL" {
		t.Errorf("cvss = %v/%q, want 10.0/CRITICAL", c.CVSSScore, c.CVSSSeverity)
	}
	if !c.IsKEV || !c.KEVRansomware {
		t.Errorf("expected KEV + ransomware, got is_kev=%v ransomware=%v", c.IsKEV, c.KEVRansomware)
	}
	if c.EPSS == nil || *c.EPSS < 0.9 {
		t.Errorf("epss = %v, want ~0.99999", c.EPSS)
	}
	if c.EnrichStatus != store.EnrichStatusOK {
		t.Errorf("status = %q, want ok", c.EnrichStatus)
	}
}

func TestRunSkipsFreshAndMarksNotFound(t *testing.T) {
	st := newStore(t, "CVE-2099-99999")
	s := newSources(t)
	if stats := runAfter(t, st, s, 0); stats.NotFound != 1 {
		t.Errorf("NotFound = %d, want 1", stats.NotFound)
	}
	if stats := runAfter(t, st, s, 0); stats.Total != 0 {
		t.Errorf("second run Total = %d, want 0 (not_found within negative TTL is skipped)", stats.Total)
	}
}

func TestRunAsksNobodyWhenTheStoreHasNoCVEs(t *testing.T) {
	s := newSources(t)
	s.down["kev"] = true
	if stats := runAfter(t, newStore(t), s, 0); stats != (Stats{}) {
		t.Errorf("stats = %+v, want nothing done", stats)
	}
}

func TestKEVCatalogAppliesToEveryStoredCVE(t *testing.T) {
	const listed, removed = "CVE-2026-0001", "CVE-2026-0002"
	st := newStore(t, listed, removed)
	s := newSources(t)
	s.records[listed], s.records[removed] = record("a"), record("b")
	s.kev = []string{removed}
	runAfter(t, st, s, 0)

	s.kev = []string{listed}
	if stats := runAfter(t, st, s, 1); stats.Total != 0 {
		t.Fatalf("Total = %d, want both records still fresh", stats.Total)
	}
	if c := getCVE(t, st, listed); !c.IsKEV || c.KEVDateAdded != "2026-07-01" {
		t.Errorf("%s was added to the catalog: is_kev=%v date=%q", listed, c.IsKEV, c.KEVDateAdded)
	}
	if c := getCVE(t, st, removed); c.IsKEV || c.KEVDateAdded != "" {
		t.Errorf("%s was removed from the catalog: is_kev=%v date=%q", removed, c.IsKEV, c.KEVDateAdded)
	}
}

func TestFailedKEVDownloadIsAnErrorAndKeepsTheFlag(t *testing.T) {
	const id = "CVE-2026-0001"
	st := newStore(t, id)
	s := newSources(t)
	s.kev = []string{id}
	runAfter(t, st, s, 0)
	s.down["kev"] = true
	if _, err := Run(context.Background(), st, s.clients, start.Add(48*time.Hour), cacheTTLHours, negativeTTLHours); err == nil {
		t.Error("a failed KEV download was not reported")
	}
	if !getCVE(t, st, id).IsKEV {
		t.Error("a failed KEV download cleared is_kev")
	}
}

func TestFailedRecordLookupKeepsKEVAndEPSS(t *testing.T) {
	const id = "CVE-2026-0001"
	st := newStore(t, id)
	s := newSources(t)
	s.records[id], s.kev, s.epss[id] = record("a"), []string{id}, "0.97"
	s.down["record"] = true
	stats := runAfter(t, st, s, 0)
	if stats.Errors != 1 || stats.FirstError == nil || !strings.Contains(stats.FirstError.Error(), "status 403") {
		t.Errorf("stats = %+v, want one error with its reason", stats)
	}
	c := getCVE(t, st, id)
	if !c.IsKEV || c.EPSS == nil || *c.EPSS != 0.97 {
		t.Errorf("is_kev=%v epss=%v, want both stored without the record", c.IsKEV, c.EPSS)
	}
	s.down["record"] = false
	if stats := runAfter(t, st, s, 1); stats.Enriched != 1 {
		t.Errorf("stats = %+v, want the record fetched in the next run", stats)
	}
}

func TestEPSSOutage(t *testing.T) {
	const known, fresh = "CVE-2026-0001", "CVE-2026-0002"
	st := newStore(t, known)
	s := newSources(t)
	s.records[known], s.records[fresh] = record("a"), record("b")
	s.epss[known], s.epss[fresh] = "0.97", "0.42"
	runAfter(t, st, s, 0)

	if err := st.UpsertCVEStub(fresh); err != nil {
		t.Fatal(err)
	}
	s.down["epss"] = true
	stats := runAfter(t, st, s, 25)
	if stats.Enriched != 2 || stats.Errors != 1 {
		t.Errorf("stats = %+v, want both records enriched and the outage counted", stats)
	}
	if c := getCVE(t, st, known); c.EPSS == nil || *c.EPSS != 0.97 {
		t.Errorf("the outage changed the stored score to %v", c.EPSS)
	}

	s.down["epss"] = false
	s.epss[known] = "0.98"
	runAfter(t, st, s, 26)
	for id, want := range map[string]float64{known: 0.98, fresh: 0.42} {
		if c := getCVE(t, st, id); c.EPSS == nil || *c.EPSS != want {
			t.Errorf("%s: epss = %v one hour after the outage, want %v", id, c.EPSS, want)
		}
	}
}

func manyCVEs(t *testing.T, n int) (*store.Store, *sources) {
	t.Helper()
	s := newSources(t)
	s.clients.Core = unavailableSource{}
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%04d", 1000+i)
		s.epss[ids[i]] = "0.5"
	}
	return newStore(t, ids...), s
}

func TestRefusedEPSSBatchLeavesTheOthersAlone(t *testing.T) {
	const last = 7
	st, s := manyCVEs(t, cve.EPSSBatchSize+last)
	s.refusedBatch = 1
	stats := runAfter(t, st, s, 0)
	if stats.FirstError == nil || !strings.Contains(stats.FirstError.Error(), "status 404") {
		t.Errorf("first error = %v, want the refused batch", stats.FirstError)
	}
	due, err := st.CVEsNeedingEPSS(start.Unix(), cacheTTLHours*secondsPerHour, negativeTTLHours*secondsPerHour)
	if err != nil || len(due) != cve.EPSSBatchSize {
		t.Errorf("%d CVEs are still due (%v), want the %d of the refused batch and none of the other %d", len(due), err, cve.EPSSBatchSize, last)
	}
}

func TestSilentEPSSServiceIsAskedOncePerRun(t *testing.T) {
	const patience = 50 * time.Millisecond
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for name, tc := range map[string]struct {
		scheme string
		client *http.Client
	}{
		"no answer":             {"http://", &http.Client{Timeout: patience}},
		"stalled TLS handshake": {"https://", &http.Client{Transport: &http.Transport{TLSHandshakeTimeout: patience}}},
	} {
		t.Run(name, func(t *testing.T) {
			st, s := manyCVEs(t, 3*cve.EPSSBatchSize)
			s.clients.EPSS = cve.NewEPSSClient(tc.client, tc.scheme+silent.Addr().String())
			stats := runAfter(t, st, s, 0)
			if stats.Total != 3*cve.EPSSBatchSize {
				t.Errorf("Total = %d, want the CVE records looked up all the same", stats.Total)
			}
			if got := stats.Errors - stats.Total; got != 1 {
				t.Errorf("%d batches waited for a service that does not answer, want 1", got)
			}
		})
	}
}

func TestEPSSIsAskedInBatchesAndOnlyWhenDue(t *testing.T) {
	st, s := manyCVEs(t, 2*cve.EPSSBatchSize+1)
	runAfter(t, st, s, 0)
	if got, want := fmt.Sprint(s.batches), fmt.Sprint([]int{cve.EPSSBatchSize, cve.EPSSBatchSize, 1}); got != want {
		t.Errorf("batches = %s, want %s", got, want)
	}
	due, err := st.CVEsNeedingEPSS(start.Unix(), cacheTTLHours*secondsPerHour, negativeTTLHours*secondsPerHour)
	if err != nil || len(due) != 0 {
		t.Errorf("%d CVEs are still due right after their scores arrived (%v)", len(due), err)
	}
}

func TestRecordThatDisappearsKeepsItsData(t *testing.T) {
	const id = "CVE-2026-0001"
	st := newStore(t, id)
	s := newSources(t)
	s.records[id] = record("kept")
	runAfter(t, st, s, 0)
	delete(s.records, id)
	if stats := runAfter(t, st, s, 25); stats.NotFound != 1 {
		t.Fatalf("stats = %+v, want one not found", stats)
	}
	c := getCVE(t, st, id)
	if c.Description != "kept" || c.CVSSScore == nil {
		t.Errorf("one 404 erased the stored record: %+v", c)
	}
}

func TestRecordTextIsCleaned(t *testing.T) {
	const id = "CVE-2026-0001"
	st := newStore(t, id)
	s := newSources(t)
	s.records[id] = `{"containers":{"cna":{
		"descriptions":[{"lang":"en","value":"first\u001b[2J\n\nsecond"}],
		"problemTypes":[{"descriptions":[{"cweId":"CWE\u009b-79"}]}],
		"metrics":[{"cvssV3_1":{"version":"3\u001b.1","baseScore":9.8,"baseSeverity":"HI\u0007GH","vectorString":"AV\u001b:N"}}]}}}`
	s.kev, s.kevDate = []string{id}, "2026-07\x1b-01"
	runAfter(t, st, s, 0)
	c := getCVE(t, st, id)
	got := []string{c.Description, c.CWE, c.CVSSVersion, c.CVSSSeverity, c.CVSSVector, c.KEVDateAdded}
	want := []string{"first[2J\n\nsecond", "CWE-79", "3.1", "HIGH", "AV:N", "2026-07-01"}
	if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
		t.Errorf("stored %q, want %q", got, want)
	}
}

type unavailableSource struct{}

func (unavailableSource) Fetch(context.Context, string) (cve.CoreResult, error) {
	return cve.CoreResult{}, errors.New("unavailable")
}

type budgetedSource struct {
	left     int
	exceeded context.CancelFunc
}

func (s *budgetedSource) Fetch(ctx context.Context, _ string) (cve.CoreResult, error) {
	if s.left == 0 {
		s.exceeded()
		return cve.CoreResult{}, ctx.Err()
	}
	s.left--
	return cve.CoreResult{Found: true}, nil
}

func TestShortBudgetReachesEveryCVEInTurn(t *testing.T) {
	const added = "CVE-2026-9999"
	var ids []string
	for i := range 9 {
		ids = append(ids, fmt.Sprintf("CVE-2021-%04d", 1000+i))
	}
	st := newStore(t, ids...)
	s := newSources(t)
	refresh := func(hours, budget int) (Stats, error) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.clients.Core = &budgetedSource{left: budget, exceeded: cancel}
		return Run(ctx, st, s.clients, start.Add(time.Duration(hours)*time.Hour), cacheTTLHours, negativeTTLHours)
	}
	if stats, err := refresh(0, len(ids)); err != nil || stats.Enriched != len(ids) {
		t.Fatalf("first run: %+v, %v", stats, err)
	}
	if err := st.UpsertCVEStub(added); err != nil {
		t.Fatal(err)
	}

	const budget = 4
	if stats, err := refresh(25, budget); !errors.Is(err, context.Canceled) || stats.Enriched != budget {
		t.Fatalf("run with a budget of %d: %+v, %v", budget, stats, err)
	}
	if getCVE(t, st, added).EnrichedAt == 0 {
		t.Error("stale CVEs used up the budget before the new one had its turn")
	}
	for hours := 50; hours <= 75; hours += 25 {
		if _, err := refresh(hours, budget); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	for _, id := range ids {
		if getCVE(t, st, id).EnrichedAt == start.Unix() {
			t.Errorf("%s was never refreshed although three runs had room for it", id)
		}
	}
}
