/*
©AngelaMos | 2026
enrich_test.go

Tests for what a run asks the sources, what it stores, and when it gives up

newSources serves all three sources locally, and a test can take each one down.

Tests:
  A CVE gets its record, its KEV entry, and its EPSS score
  The KEV list applies to every stored CVE, and a failed download ends the run
  A failed or missing answer erases nothing that is stored
  A source that is down or wants a long break is soon left alone
  Every CVE gets its turn, even if others always fail or the run is short
  A write that the store refuses ends the run

Connects to:
  enrich.go (enrich), enrichment.go - the code under test
  cvelist.go, kev.go, epss.go - the real clients take part
*/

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
	"slices"
	"strings"
	"testing"
	"testing/synctest"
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
	epssURL      string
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
		entries := []map[string]string{{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}}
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
		data := []map[string]string{}
		for _, id := range ids {
			if score, found := s.epss[id]; found {
				data = append(data, map[string]string{"cve": id, "epss": score, "percentile": "0.9"})
			}
		}
		body, _ := json.Marshal(map[string]any{"status-code": http.StatusOK, "data": data})
		return string(body), true
	})
	s.clients = Clients{
		Core: cve.NewCVEListClient(record.Client(), record.URL),
		KEV:  cve.NewKEVClient(kev.Client(), kev.URL),
		EPSS: cve.NewEPSSClient(epss.Client(), epss.URL),
	}
	s.epssURL = epss.URL
	return s
}

func record(id, description string) string {
	return fmt.Sprintf(`{"cveMetadata":{"cveId":%q},"containers":{"cna":{"descriptions":[{"lang":"en","value":%q}],"metrics":[{"cvssV3_1":{"version":"3.1","baseScore":9.8}}]}}}`, id, description)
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
	list := fileServer(t, "../../testdata/cvelist/CVE-2021-44228.json")
	kev := fileServer(t, "../../testdata/kev/kev-sample.json")
	epss := fileServer(t, "../../testdata/epss/CVE-2021-44228.json")

	st := newStore(t, "CVE-2021-44228")
	clients := Clients{
		Core: cve.NewCVEListClient(list.Client(), list.URL),
		KEV:  cve.NewKEVClient(kev.Client(), kev.URL),
		EPSS: cve.NewEPSSClient(epss.Client(), epss.URL),
	}

	stats, err := Run(context.Background(), st, clients, start, cacheTTLHours, negativeTTLHours)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Enriched() != 1 || stats.KEVHits != 1 {
		t.Fatalf("stats = %+v, want one record enriched and listed in KEV", stats)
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
	if stats := runAfter(t, st, s, 0); stats.Records.Due != 0 {
		t.Errorf("%d records due in the second run, want 0 (not_found within negative TTL is skipped)", stats.Records.Due)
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
	s.records[listed], s.records[removed] = record(listed, "a"), record(removed, "b")
	s.kev = []string{removed}
	runAfter(t, st, s, 0)

	s.kev = []string{listed}
	if stats := runAfter(t, st, s, 1); stats.Records.Due != 0 {
		t.Fatalf("%d records due, want both still fresh", stats.Records.Due)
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
	s.records[id], s.kev, s.epss[id] = record(id, "a"), []string{id}, "0.97"
	s.down["record"] = true
	stats := runAfter(t, st, s, 0)
	if failed := stats.Records; failed.Failures != 1 || failed.Waiting() != 1 || !strings.Contains(fmt.Sprint(failed.LastError), "status 403") {
		t.Errorf("records = %+v, want one failure with its reason", failed)
	}
	c := getCVE(t, st, id)
	if !c.IsKEV || c.EPSS == nil || *c.EPSS != 0.97 {
		t.Errorf("is_kev=%v epss=%v, want both stored without the record", c.IsKEV, c.EPSS)
	}
	s.down["record"] = false
	if stats := runAfter(t, st, s, 1); stats.Enriched() != 1 {
		t.Errorf("stats = %+v, want the record fetched in the next run", stats)
	}
}

func TestEPSSOutage(t *testing.T) {
	const known, fresh = "CVE-2026-0001", "CVE-2026-0002"
	st := newStore(t, known)
	s := newSources(t)
	s.records[known], s.records[fresh] = record(known, "a"), record(fresh, "b")
	s.epss[known], s.epss[fresh] = "0.97", "0.42"
	runAfter(t, st, s, 0)

	if err := st.UpsertCVEStub(fresh); err != nil {
		t.Fatal(err)
	}
	s.down["epss"] = true
	stats := runAfter(t, st, s, 25)
	if stats.Enriched() != 2 || stats.EPSS.Failures != 1 || stats.EPSS.Waiting() != 2 {
		t.Errorf("stats = %+v, want both records enriched and both scores waiting", stats)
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
	refused := runAfter(t, st, s, 0).EPSS
	if refused.Failures != 1 || refused.Waiting() != cve.EPSSBatchSize || !strings.Contains(fmt.Sprint(refused.LastError), "status 404") {
		t.Errorf("EPSS = %+v, want one refused batch", refused)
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
			if stats.Records.Due != 3*cve.EPSSBatchSize {
				t.Errorf("%d records due, want them looked up all the same", stats.Records.Due)
			}
			if stats.EPSS.Failures != 1 || stats.EPSS.Waiting() != 3*cve.EPSSBatchSize {
				t.Errorf("EPSS = %+v, want one request to a service that does not answer", stats.EPSS)
			}
		})
	}
}

type spoiledBy struct {
	cve string
	err error
}

func (s spoiledBy) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.RawQuery, s.cve) {
		return nil, s.err
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestCVEThatSpoilsItsEPSSBatchHoldsUpNobodyElse(t *testing.T) {
	const spoiler, added = "CVE-2026-1019", "CVE-2026-9999"
	for name, err := range map[string]error{
		"the batch is refused":        errors.New("refused"),
		"the batch is never answered": os.ErrDeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, s := manyCVEs(t, 20)
			run := func(hours int) {
				s.clients.EPSS = cve.NewEPSSClient(&http.Client{Transport: spoiledBy{spoiler, err}}, s.epssURL)
				runAfter(t, st, s, hours)
			}
			run(0)
			s.epss[added] = "0.5"
			if err := st.UpsertCVEStub(added); err != nil {
				t.Fatal(err)
			}
			run(1)
			if getCVE(t, st, added).EPSS == nil {
				t.Error("a new CVE has no score, because it was asked for together with those that failed")
			}
			for hours := 2; hours < 5; hours++ {
				run(hours)
			}
			for i := range 20 {
				id := fmt.Sprintf("CVE-2026-%04d", 1000+i)
				if scored := getCVE(t, st, id).EPSS != nil; scored == (id == spoiler) {
					t.Errorf("%s has a score = %v after five runs, want one for every CVE but %s", id, scored, spoiler)
				}
			}
		})
	}
}

func TestCVEsThatFailedInTheSameRunAreSplitIntoTenBatches(t *testing.T) {
	const full = cve.EPSSBatchSize
	of := func(size, count int) []int { return slices.Repeat([]int{size}, count) }
	for name, tc := range map[string]struct {
		others int
		failed []int
		want   [][]int
	}{
		"nothing due":                {0, nil, nil},
		"no failures":                {full + 1, nil, [][]int{{full, 1}}},
		"one failure":                {0, []int{1}, [][]int{{1}}},
		"ten failures":               {3, []int{10}, [][]int{{3}, of(1, 10)}},
		"eleven failures":            {3, []int{11}, [][]int{{3}, of(2, 5), {1}}},
		"a full batch":               {3, []int{full}, [][]int{{3}, of(10, 10)}},
		"more than a thousand":       {0, []int{1001}, [][]int{of(full, 10), {1}}},
		"failures of different runs": {3, []int{full, 5, 20}, [][]int{{3}, of(10, 10), of(1, 5), of(2, 10)}},
	} {
		t.Run(name, func(t *testing.T) {
			due := make([]store.DueCVE, tc.others)
			for run, count := range tc.failed {
				due = append(due, slices.Repeat([]store.DueCVE{{FailedAt: int64(run) + 1}}, count)...)
			}
			for i := range due {
				due[i].ID = fmt.Sprint(i)
			}
			var sizes []int
			var order []string
			for _, batch := range epssBatches(due) {
				sizes = append(sizes, len(batch))
				order = append(order, batch...)
			}
			if want := slices.Concat(tc.want...); !slices.Equal(sizes, want) {
				t.Errorf("batches of %v, want %v", sizes, want)
			}
			if !slices.EqualFunc(order, due, func(id string, c store.DueCVE) bool { return id == c.ID }) {
				t.Error("the batches do not follow the queue")
			}
		})
	}
}

func TestEPSSBatchThatIsNeverAnsweredGoesToTheEndOfTheQueue(t *testing.T) {
	st, s := manyCVEs(t, cve.EPSSBatchSize+1)
	const inTheSecondBatch = "CVE-2026-1000"
	s.clients.EPSS = cve.NewEPSSClient(&http.Client{Transport: spoiledBy{"CVE-2026-1100", os.ErrDeadlineExceeded}}, s.epssURL)
	if stats := runAfter(t, st, s, 0); stats.EPSS.Waiting() != cve.EPSSBatchSize+1 {
		t.Fatalf("EPSS = %+v, want the run to stop after the first batch", stats.EPSS)
	}
	runAfter(t, st, s, 1)
	if getCVE(t, st, inTheSecondBatch).EPSS == nil {
		t.Error("the next run asked for the batch that is never answered again, before the other one")
	}
}

func TestEPSSServiceThatRefusesEverythingIsNotAskedForEveryBatch(t *testing.T) {
	const cves = (failuresInARow + 2) * cve.EPSSBatchSize
	st, s := manyCVEs(t, cves)
	s.down["epss"] = true
	stats := runAfter(t, st, s, 0)
	if len(s.batches) != failuresInARow || stats.EPSS.Failures != failuresInARow || stats.EPSS.Waiting() != cves {
		t.Errorf("%d requests and EPSS = %+v, want %d requests and all %d CVEs waiting", len(s.batches), stats.EPSS, failuresInARow, cves)
	}
}

func TestEPSSServiceThatAsksForALongBreakGetsNoFurtherRequest(t *testing.T) {
	const cves = 3 * cve.EPSSBatchSize
	st, s := manyCVEs(t, cves)
	epss := &serviceWithBreaks{breakAt: func(string) int { return 120 }}
	s.clients.EPSS = cve.NewEPSSClient(&http.Client{Transport: epss}, "https://epss.example")
	stats := runAfter(t, st, s, 0)
	if len(epss.asked) != 1 || stats.EPSS.Failures != 1 || stats.EPSS.Waiting() != cves {
		t.Errorf("%d requests and EPSS = %+v, want one request and all %d CVEs waiting", len(epss.asked), stats.EPSS, cves)
	}
	if stats.Records.Due != cves {
		t.Errorf("%d records due, want them looked up all the same", stats.Records.Due)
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
	s.records[id] = record(id, "kept")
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
	s.records[id] = `{"cveMetadata":{"cveId":"CVE-2026-0001"},"containers":{"cna":{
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

type flakySource struct {
	answers string
	asked   int
}

func (s *flakySource) Fetch(context.Context, string) (cve.CoreResult, error) {
	fails := s.answers[s.asked%len(s.answers)] == 'x'
	s.asked++
	if fails {
		return cve.CoreResult{}, errors.New("unavailable")
	}
	return cve.CoreResult{Found: true}, nil
}

type brokenRecords []string

func (b brokenRecords) Fetch(_ context.Context, id string) (cve.CoreResult, error) {
	if slices.Contains(b, id) {
		return cve.CoreResult{}, errors.New("unavailable")
	}
	return cve.CoreResult{Found: true}, nil
}

func TestThreeRecordsThatNeverArriveCostTheOthersAtMostOneRun(t *testing.T) {
	for name, queue := range map[string]string{
		"at the head":             "xxx.........",
		"at both ends":            "xxx........x",
		"more than one run needs": "xxxxxxxx....",
		"in the middle":           "....xxxx....",
		"everywhere":              "x.xx.xxx.x.x",
		"all but one":             "xxxxx.xxxxxx",
	} {
		untilAllHaveFailed := len(queue) / failuresInARow
		for history, outage := range map[string]int{"none has failed before": 0, "after an outage": untilAllHaveFailed} {
			t.Run(name+"/"+history, func(t *testing.T) {
				st, s := manyCVEs(t, len(queue))
				for hours := range outage {
					runAfter(t, st, s, hours)
				}
				position := func(i int) string { return fmt.Sprintf("CVE-2026-%04d", 1000+len(queue)-1-i) }
				var broken brokenRecords
				for i, state := range queue {
					if state == 'x' {
						broken = append(broken, position(i))
					}
				}
				s.clients.Core = broken
				for hours := range len(broken)/failuresInARow + 1 {
					runAfter(t, st, s, outage+hours)
				}
				for i, state := range queue {
					if arrived := getCVE(t, st, position(i)).EnrichedAt != 0; arrived != (state == '.') {
						t.Errorf("position %d of %s: record stored = %v", i, queue, arrived)
					}
				}
			})
		}
	}
}

type fixedAnswer string

func (a fixedAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(a))), Request: req}, nil
}

type serviceWithBreaks struct {
	breakAt   func(id string) int
	asked     []string
	breakEnds time.Time
	ignored   int
}

func (s *serviceWithBreaks) RoundTrip(req *http.Request) (*http.Response, error) {
	if time.Now().Before(s.breakEnds) {
		s.ignored++
	}
	id := strings.TrimSuffix(filepath.Base(req.URL.Path), ".json")
	s.asked = append(s.asked, id)
	if seconds := s.breakAt(id); seconds > 0 {
		s.breakEnds = time.Now().Add(time.Duration(seconds) * time.Second)
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": {fmt.Sprint(seconds)}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	}
	return fixedAnswer(record(id, "a flaw")).RoundTrip(req)
}

func (s *serviceWithBreaks) asCVEList() Clients {
	const kev, epss = fixedAnswer(`{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`), fixedAnswer(`{"status-code":200,"data":[]}`)
	return Clients{
		Core: cve.NewCVEListClient(&http.Client{Transport: s}, "https://list.example"),
		KEV:  cve.NewKEVClient(&http.Client{Transport: kev}, "https://kev.example"),
		EPSS: cve.NewEPSSClient(&http.Client{Transport: epss}, "https://epss.example"),
	}
}

func TestShortBreaksOfTheCVEListCostNoRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const cves, perSecond = 40, 10
		requests := map[int64]int{}
		list := &serviceWithBreaks{breakAt: func(string) int {
			second := time.Now().Unix()
			if requests[second]++; requests[second] > perSecond {
				return 1
			}
			return 0
		}}
		ids := make([]string, cves)
		for i := range ids {
			ids[i] = fmt.Sprintf("CVE-2026-%04d", 1000+i)
		}
		stats, err := Run(t.Context(), newStore(t, ids...), list.asCVEList(), start, cacheTTLHours, negativeTTLHours)
		if err != nil || stats.Enriched() != cves || stats.Records.Failures > 0 {
			t.Errorf("records = %+v, %v; want all %d in one run", stats.Records, err, cves)
		}
		if breaks := len(list.asked) - cves; breaks == 0 || list.ignored > 0 {
			t.Errorf("the list asked for %d breaks and got %d requests during them", breaks, list.ignored)
		}
	})
}

func TestRecordThatAlwaysBringsABreakDoesNotKeepTheOthersWaiting(t *testing.T) {
	const newest, second, third = "CVE-2026-1003", "CVE-2026-1002", "CVE-2026-1001"
	for name, tc := range map[string]struct {
		seconds int
		runs    [][]string
	}{
		"short breaks":                     {5, [][]string{{newest, newest, newest, second, third}, {newest, newest, newest}}},
		"more than a minute in two breaks": {40, [][]string{{newest, newest}, {second, third, newest, newest}}},
		"more than a minute at once":       {120, [][]string{{newest}, {second, third, newest}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := newStore(t, third, second, newest)
				list := &serviceWithBreaks{breakAt: func(id string) int {
					if id == newest {
						return tc.seconds
					}
					return 0
				}}
				for hours, want := range tc.runs {
					list.asked = nil
					stats, err := Run(t.Context(), st, list.asCVEList(), start.Add(time.Duration(hours)*time.Hour), cacheTTLHours, negativeTTLHours)
					if err != nil || !slices.Equal(list.asked, want) {
						t.Errorf("run %d asked for %q, %v; want %q", hours+1, list.asked, err, want)
					}
					if stats.Records.Failures != 1 {
						t.Errorf("run %d: records = %+v, want one failed lookup", hours+1, stats.Records)
					}
					time.Sleep(time.Hour)
				}
				for _, id := range []string{second, third} {
					if getCVE(t, st, id).EnrichedAt == 0 {
						t.Errorf("%s has no record after %d runs", id, len(tc.runs))
					}
				}
				if list.ignored > 0 {
					t.Errorf("the list got %d requests during a break it had asked for", list.ignored)
				}
			})
		})
	}
}

type refusedOnce struct {
	then    func(*http.Request) (*http.Response, error)
	refused bool
}

func (r *refusedOnce) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.refused {
		return r.then(req)
	}
	r.refused = true
	return &http.Response{StatusCode: http.StatusForbidden, Body: http.NoBody, Request: req}, nil
}

func TestLastErrorSaysWhyTheRunGaveUp(t *testing.T) {
	busy := &serviceWithBreaks{breakAt: func(string) int { return 900 }}
	for reason, then := range map[string]func(*http.Request) (*http.Response, error){
		"status 429, retry after 15m0s": busy.RoundTrip,
		"i/o timeout":                   func(*http.Request) (*http.Response, error) { return nil, os.ErrDeadlineExceeded },
	} {
		t.Run(reason, func(t *testing.T) {
			st, s := manyCVEs(t, 3*cve.EPSSBatchSize)
			s.clients.Core = cve.NewCVEListClient(&http.Client{Transport: &refusedOnce{then: then}}, "https://list.example")
			s.clients.EPSS = cve.NewEPSSClient(&http.Client{Transport: &refusedOnce{then: then}}, "https://epss.example")
			stats := runAfter(t, st, s, 0)
			for source, progress := range map[string]Progress{"CVE List": stats.Records, "EPSS": stats.EPSS} {
				if progress.Failures < 2 || !strings.HasSuffix(fmt.Sprint(progress.LastError), reason) {
					t.Errorf("%s: %+v, want a refusal and then %q as the last error", source, progress, reason)
				}
			}
		})
	}
}

func TestRecordsThatFailedBeforeDelayNeitherNewNorStaleOnes(t *testing.T) {
	const added = "CVE-2026-9999"
	st, s := manyCVEs(t, 8)
	healthy := []string{"CVE-2026-1000", "CVE-2026-1001", added}
	broken := brokenRecords{"CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005", "CVE-2026-1006", "CVE-2026-1007"}
	s.clients.Core = broken
	const untilAllHaveFailed = 2
	for hours := range untilAllHaveFailed {
		runAfter(t, st, s, hours)
	}
	if err := st.UpsertCVEStub(added); err != nil {
		t.Fatal(err)
	}
	const lastDay = 4
	for day := range lastDay + 1 {
		if day == lastDay {
			broken = append(broken, added)
			s.clients.Core = broken
			healthy = slices.DeleteFunc(healthy, func(id string) bool { return id == added })
		}
		hours := untilAllHaveFailed + day*(cacheTTLHours+1)
		runAfter(t, st, s, hours)
		for _, id := range healthy {
			if got, want := getCVE(t, st, id).EnrichedAt, start.Unix()+int64(hours)*secondsPerHour; got != want {
				t.Errorf("%s was not looked up in the run after %d hours", id, hours)
			}
		}
	}
}

func TestSourceThatIsDownIsNotAskedForEveryCVE(t *testing.T) {
	const cves = 12
	for name, tc := range map[string]struct {
		answers         string
		asked, enriched int
	}{
		"down":                {"x", failuresInARow, 0},
		"goes down":           {"....xxxxxxxx", 4 + failuresInARow, 4},
		"fails now and then":  {"xx.", cves, 4},
		"fails at the end":    {".........xxx", cves, 9},
		"answers every time":  {".", cves, cves},
		"is down for one CVE": {"...........x", cves, cves - 1},
	} {
		t.Run(name, func(t *testing.T) {
			st, s := manyCVEs(t, cves)
			source := &flakySource{answers: tc.answers}
			s.clients.Core = source
			stats := runAfter(t, st, s, 0)
			if source.asked != tc.asked || stats.Enriched() != tc.enriched || stats.Records.Waiting() != cves-tc.enriched {
				t.Errorf("asked %d times, enriched %d, and %d waiting, want %d, %d, and %d",
					source.asked, stats.Enriched(), stats.Records.Waiting(), tc.asked, tc.enriched, cves-tc.enriched)
			}

			s.clients.Core = &flakySource{answers: "."}
			if stats := runAfter(t, st, s, 1); stats.Enriched() != cves-tc.enriched {
				t.Errorf("the next run enriched %d CVEs, want the other %d", stats.Enriched(), cves-tc.enriched)
			}
		})
	}
}

func TestLongOutageCostsEveryRunTheSameFewLookups(t *testing.T) {
	const cves = 12
	st, s := manyCVEs(t, cves)
	source := &flakySource{answers: "x"}
	s.clients.Core = source
	for hours := range cves {
		before := source.asked
		runAfter(t, st, s, hours)
		if asked := source.asked - before; asked != failuresInARow {
			t.Errorf("run %d of the outage asked %d times, want %d", hours+1, asked, failuresInARow)
		}
	}
	s.clients.Core = &flakySource{answers: "."}
	if stats := runAfter(t, st, s, cves); stats.Enriched() != cves {
		t.Errorf("the first run after the outage enriched %d of %d CVEs", stats.Enriched(), cves)
	}
}

func TestRunEndsWhenTheStoreRefusesAWrite(t *testing.T) {
	for column, down := range map[string]string{
		"epss_at":          "",
		"epss_failed_at":   "epss",
		"enriched_at":      "",
		"lookup_failed_at": "record",
	} {
		t.Run(column, func(t *testing.T) {
			st, s := manyCVEs(t, 5)
			s.down["epss"] = down == "epss"
			source := &flakySource{answers: "."}
			if down == "record" {
				source.answers = "x"
			}
			s.clients.Core = source
			if _, err := st.DB().Exec(`CREATE TRIGGER disk_full BEFORE UPDATE OF ` + column + ` ON cves BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			if _, err := Run(context.Background(), st, s.clients, start, cacheTTLHours, negativeTTLHours); err == nil || !strings.Contains(err.Error(), "disk full") {
				t.Errorf("err = %v, want the refusal of the store", err)
			}
			if source.asked > 1 {
				t.Errorf("%d more lookups although nothing can be stored", source.asked-1)
			}
		})
	}
}

type budgetedSource struct {
	left     int
	exceeded context.CancelFunc
	failing  string
}

func (s *budgetedSource) Fetch(ctx context.Context, id string) (cve.CoreResult, error) {
	if s.left == 0 {
		s.exceeded()
		return cve.CoreResult{}, ctx.Err()
	}
	s.left--
	if id == s.failing {
		return cve.CoreResult{}, errors.New("unavailable")
	}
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
	if stats, err := refresh(0, len(ids)); err != nil || stats.Enriched() != len(ids) {
		t.Fatalf("first run: %+v, %v", stats, err)
	}
	if err := st.UpsertCVEStub(added); err != nil {
		t.Fatal(err)
	}

	const budget = 4
	if stats, err := refresh(25, budget); !errors.Is(err, context.Canceled) || stats.Enriched() != budget {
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

func TestShortBudgetReachesACVEWhoseFirstLookupFailed(t *testing.T) {
	const cves, budget, unlucky = 9, 4, "CVE-2026-1008"
	st, s := manyCVEs(t, cves)
	for days := range 4 {
		ctx, cancel := context.WithCancel(context.Background())
		source := &budgetedSource{left: budget, exceeded: cancel}
		if days == 0 {
			source.failing = unlucky
		}
		s.clients.Core = source
		now := start.Add(time.Duration(days*(cacheTTLHours+1)) * time.Hour)
		_, err := Run(ctx, st, s.clients, now, cacheTTLHours, negativeTTLHours)
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run %d: err = %v, want it to end with its budget", days+1, err)
		}
	}
	if getCVE(t, st, unlucky).EnrichedAt == 0 {
		t.Errorf("%s failed once and never had another turn", unlucky)
	}
}
