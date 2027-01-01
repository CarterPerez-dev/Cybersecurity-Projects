/*
©AngelaMos | 2026
cve_test.go

Tests for the lookup queues, the CVE columns, and the lists of articles

Tests:
  A CVE is due if it was never looked up or its answer is too old
  The record that was looked up the longest ago comes first, failed or not
  CVEs of a failed EPSS batch come after all the others
  An answer clears the mark of a failed lookup
  The record, KEV, and EPSS keep each other's data
  Articles are filtered by KEV, score, keyword, source, and age
  The upgrade that added failed lookups loses nothing about a CVE

Connects to:
  enrichment.go, store.go - the code under test
  store_test.go, fetch_state_test.go - have openTemp, upgradeFrom, seedSource
  digest_test.go, watch_test.go (store) - use addCVEs and enrich as well
*/

package store

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func enrich(t *testing.T, s *Store, cveID string, cvss float64, kev bool, at int64) {
	t.Helper()
	if err := s.UpdateCVERecord(CVE{ID: cveID, CVSSScore: &cvss, CVSSSeverity: "CRITICAL", EnrichedAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKEV(t.Context(), map[string]KEVStatus{cveID: {Listed: kev}}); err != nil {
		t.Fatal(err)
	}
}

func addCVEs(t *testing.T, s *Store, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := s.UpsertCVEStub(id); err != nil {
			t.Fatal(err)
		}
	}
}

func seedArticleWithCVE(t *testing.T, s *Store, cveID string, cvss float64, kev bool) int64 {
	t.Helper()
	sourceID, err := s.UpsertSource(SourceInput{
		Name: "src", URL: "https://ex.example/feed", Type: "rss", Weight: 1, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	articleID, err := s.InsertArticle(Article{
		SourceID: sourceID, CanonicalURL: "https://ex.example/a", ContentHash: "ch", TitleHash: "th",
		Title: "Exploit in the wild", Summary: "details", PublishedAt: 1000, FetchedAt: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	addCVEs(t, s, cveID)
	if err := s.LinkArticleCVE(articleID, cveID); err != nil {
		t.Fatal(err)
	}
	enrich(t, s, cveID, cvss, kev, 2000)
	return articleID
}

func TestArticlesForCVE(t *testing.T) {
	s := openTemp(t)
	seedArticleWithCVE(t, s, "CVE-2026-1", 9.8, true)
	got, err := s.ArticlesForCVE("CVE-2026-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "Exploit in the wild" {
		t.Errorf("ArticlesForCVE = %+v, want one article", got)
	}
}

func TestLinkArticleCVEIsIdempotent(t *testing.T) {
	s := openTemp(t)
	id := seedArticleWithCVE(t, s, "CVE-2026-1", 5.0, false)
	if err := s.LinkArticleCVE(id, "CVE-2026-1"); err != nil {
		t.Fatalf("re-link should be a no-op: %v", err)
	}
	got, _ := s.ArticlesForCVE("CVE-2026-1")
	if len(got) != 1 {
		t.Errorf("duplicate link produced %d rows, want 1", len(got))
	}
}

func TestListArticlesFilters(t *testing.T) {
	s := openTemp(t)
	seedArticleWithCVE(t, s, "CVE-2026-1", 9.8, true)

	if got, _ := s.ListArticles(ListFilter{KEV: true}); len(got) != 1 {
		t.Errorf("--kev returned %d, want 1", len(got))
	}
	if got, _ := s.ListArticles(ListFilter{MinCVSS: 9.0}); len(got) != 1 {
		t.Errorf("--min-cvss 9 returned %d, want 1", len(got))
	}
	if got, _ := s.ListArticles(ListFilter{MinCVSS: 10.0}); len(got) != 0 {
		t.Errorf("--min-cvss 10 returned %d, want 0", len(got))
	}
	if got, _ := s.ListArticles(ListFilter{Keyword: "exploit"}); len(got) != 1 {
		t.Errorf("--keyword returned %d, want 1", len(got))
	}
	if got, _ := s.ListArticles(ListFilter{Source: "nope"}); len(got) != 0 {
		t.Errorf("unknown source returned %d, want 0", len(got))
	}
}

func TestUndatedArticlesAreListedByTheirFetchTime(t *testing.T) {
	s := openTemp(t)
	src := seedSource(t, s)
	var items []FeedItem
	for _, a := range []Article{
		{Title: "old", CanonicalURL: "u1", PublishedAt: 100, FetchedAt: 900},
		{Title: "undated", CanonicalURL: "u2", FetchedAt: 900},
		{Title: "recent", CanonicalURL: "u3", PublishedAt: 800, FetchedAt: 900},
	} {
		a.SourceID, a.ContentHash = src, a.CanonicalURL
		items = append(items, FeedItem{Article: a, CVEs: []string{"CVE-2026-1"}})
	}
	if _, err := s.StoreFeed(t.Context(), src, items, FetchState{}); err != nil {
		t.Fatal(err)
	}
	titles := func(articles []ArticleSummary, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range articles {
			out = append(out, a.Title)
		}
		return strings.Join(out, ", ")
	}
	if got := titles(s.ListArticles(ListFilter{Since: 500})); got != "undated, recent" {
		t.Errorf("articles since 500 = %s, want undated (fetched at 900), then recent", got)
	}
	if got := titles(s.ArticlesForCVE("CVE-2026-1")); got != "undated, recent, old" {
		t.Errorf("articles naming the CVE = %s, want undated, recent, old", got)
	}
}

func TestCVEsNeedingEnrichment(t *testing.T) {
	s := openTemp(t)
	addCVEs(t, s, "CVE-2026-1")
	need, err := s.CVEsNeedingEnrichment(10000, 3600, 1800)
	if err != nil {
		t.Fatal(err)
	}
	if len(need) != 1 {
		t.Fatalf("fresh stub should need enrichment, got %d", len(need))
	}
	enrich(t, s, "CVE-2026-1", 5.0, false, 9000)
	if need, _ := s.CVEsNeedingEnrichment(10000, 3600, 1800); len(need) != 0 {
		t.Errorf("recently enriched cve should be skipped, got %d", len(need))
	}
	if need, _ := s.CVEsNeedingEnrichment(99999, 3600, 1800); len(need) != 1 {
		t.Errorf("stale cve (past TTL) should need re-enrichment, got %d", len(need))
	}
}

func TestRecordLookupLongestAgoIsTheNextInTheQueue(t *testing.T) {
	s := openTemp(t)
	const never = 0
	for _, c := range []struct {
		id               string
		answered, failed int64
	}{
		{"CVE-2026-0001", never, never},
		{"CVE-2026-0002", never, never},
		{"CVE-2026-0003", 100, never},
		{"CVE-2026-0004", 200, never},
		{"CVE-2026-0005", never, 150},
		{"CVE-2026-0006", 50, 200},
	} {
		addCVEs(t, s, c.id)
		if c.answered != never {
			enrich(t, s, c.id, 5.0, false, c.answered)
		}
		if c.failed != never {
			if err := s.MarkLookupFailed(c.id, c.failed); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := s.CVEsNeedingEnrichment(99999, 3600, 1800)
	if err != nil {
		t.Fatal(err)
	}
	want := []DueCVE{
		{ID: "CVE-2026-0002"},
		{ID: "CVE-2026-0001"},
		{ID: "CVE-2026-0003"},
		{ID: "CVE-2026-0005", FailedAt: 150},
		{ID: "CVE-2026-0004"},
		{ID: "CVE-2026-0006", FailedAt: 200},
	}
	if !slices.Equal(got, want) {
		t.Errorf("queue = %v, want %v", got, want)
	}
}

func TestCVEsOfFailedEPSSBatchesComeLast(t *testing.T) {
	s := openTemp(t)
	addCVEs(t, s, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004")
	for _, step := range []error{
		s.UpdateEPSS(t.Context(), []CVE{{ID: "CVE-2026-0003"}}, 300),
		s.UpdateEPSS(t.Context(), []CVE{{ID: "CVE-2026-0004"}}, 50),
		s.MarkEPSSFailed(t.Context(), []string{"CVE-2026-0002"}, 100),
		s.MarkEPSSFailed(t.Context(), []string{"CVE-2026-0004"}, 90),
	} {
		if step != nil {
			t.Fatal(step)
		}
	}
	got, err := s.CVEsNeedingEPSS(99999, 3600, 1800)
	if err != nil {
		t.Fatal(err)
	}
	want := []DueCVE{
		{ID: "CVE-2026-0001"},
		{ID: "CVE-2026-0003"},
		{ID: "CVE-2026-0004", FailedAt: 90},
		{ID: "CVE-2026-0002", FailedAt: 100},
	}
	if !slices.Equal(got, want) {
		t.Errorf("queue = %v, want %v", got, want)
	}
}

func TestAnAnswerMakesUpForAFailedLookup(t *testing.T) {
	const id = "CVE-2026-0001"
	s := openTemp(t)
	addCVEs(t, s, id)
	for name, tc := range map[string]struct {
		fail, answer func() error
		due          func(now, positiveTTL, negativeTTL int64) ([]DueCVE, error)
	}{
		"record": {
			func() error { return s.MarkLookupFailed(id, 100) },
			func() error { return s.UpdateCVERecord(CVE{ID: id, EnrichedAt: 200}) },
			s.CVEsNeedingEnrichment,
		},
		"record not found": {
			func() error { return s.MarkLookupFailed(id, 100) },
			func() error { return s.MarkCVENotFound(id, 200) },
			s.CVEsNeedingEnrichment,
		},
		"EPSS": {
			func() error { return s.MarkEPSSFailed(t.Context(), []string{id}, 100) },
			func() error { return s.UpdateEPSS(t.Context(), []CVE{{ID: id}}, 200) },
			s.CVEsNeedingEPSS,
		},
	} {
		for _, step := range []struct {
			do       func() error
			failedAt int64
		}{{tc.fail, 100}, {tc.answer, 0}} {
			if err := step.do(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			due, err := tc.due(99999, 3600, 1800)
			if want := []DueCVE{{ID: id, FailedAt: step.failedAt}}; err != nil || !slices.Equal(due, want) {
				t.Errorf("%s: queue = %v, %v; want %v", name, due, err, want)
			}
		}
	}
}

func TestUpgradeKeepsWhatIsKnownAboutEveryCVE(t *testing.T) {
	const versionWithoutFailedLookups = 7
	s := upgradeFrom(t, versionWithoutFailedLookups,
		`INSERT INTO cves (id) VALUES ('CVE-2026-0001')`,
		`INSERT INTO cves (id, description, cvss_score, cvss_version, cvss_severity, cvss_vector, cwe,
				is_kev, kev_date_added, kev_ransomware, epss, epss_percentile, epss_at,
				nvd_published, nvd_modified, enriched_at, enrich_status)
			VALUES ('CVE-2025-0001', 'a flaw', 9.8, '3.1', 'CRITICAL', 'AV:N', 'CWE-79',
				1, '2026-07-01', 1, 0.42, 0.9, 600, '2025-01-01', '2025-02-01', 500, 'ok')`)
	score, epss, percentile := 9.8, 0.42, 0.9
	want := CVE{
		ID: "CVE-2025-0001", Description: "a flaw",
		CVSSScore: &score, CVSSVersion: "3.1", CVSSSeverity: "CRITICAL", CVSSVector: "AV:N", CWE: "CWE-79",
		IsKEV: true, KEVDateAdded: "2026-07-01", KEVRansomware: true, EPSS: &epss, EPSSPercentile: &percentile,
		Published: "2025-01-01", Modified: "2025-02-01", EnrichedAt: 500, EnrichStatus: EnrichStatusOK,
	}
	if got, err := s.GetCVE(want.ID); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("CVE = %+v, %v; want %+v", got, err, want)
	}
	queue := []DueCVE{{ID: "CVE-2026-0001"}, {ID: "CVE-2025-0001"}}
	for source, due := range map[string]func(now, positiveTTL, negativeTTL int64) ([]DueCVE, error){
		"records": s.CVEsNeedingEnrichment, "EPSS": s.CVEsNeedingEPSS,
	} {
		if got, err := due(99999, 3600, 1800); err != nil || !slices.Equal(got, queue) {
			t.Errorf("%s: queue = %v, %v; want %v", source, got, err, queue)
		}
		if got, err := due(700, 3600, 1800); err != nil || !slices.Equal(got, queue[:1]) {
			t.Errorf("%s: queue = %v, %v; want only the CVE that was never looked up", source, got, err)
		}
	}
}

func TestCVEsNeedingEPSS(t *testing.T) {
	s := openTemp(t)
	addCVEs(t, s, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	score := 0.5
	if err := s.UpdateEPSS(t.Context(), []CVE{
		{ID: "CVE-2026-0001", EPSS: &score, EPSSPercentile: &score},
		{ID: "CVE-2026-0002"},
	}, 10000); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		now  int64
		want []string
	}{
		{"right after the answer", 10000, []string{"CVE-2026-0003"}},
		{"past the negative TTL", 12000, []string{"CVE-2026-0003", "CVE-2026-0002"}},
		{"past the cache TTL", 14000, []string{"CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001"}},
	} {
		due, err := s.CVEsNeedingEPSS(tc.now, 3600, 1800)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range due {
			got = append(got, c.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: due = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEnrichmentSourcesKeepEachOthersData(t *testing.T) {
	const id = "CVE-2026-0001"
	s := openTemp(t)
	addCVEs(t, s, id)
	score := 9.8
	write := []struct {
		name string
		do   func() error
	}{
		{"record", func() error {
			return s.UpdateCVERecord(CVE{ID: id, Description: "d", CVSSScore: &score, CWE: "CWE-1", EnrichedAt: 5})
		}},
		{"KEV", func() error {
			return s.UpdateKEV(t.Context(), map[string]KEVStatus{id: {Listed: true, DateAdded: "2026-07-01", Ransomware: true}})
		}},
		{"EPSS", func() error {
			return s.UpdateEPSS(t.Context(), []CVE{{ID: id, EPSS: &score, EPSSPercentile: &score}}, 5)
		}},
		{"no EPSS score in the answer", func() error { return s.UpdateEPSS(t.Context(), []CVE{{ID: id}}, 6) }},
		{"record not found", func() error { return s.MarkCVENotFound(id, 7) }},
	}
	for _, w := range write {
		if err := w.do(); err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
	}
	c, err := s.GetCVE(id)
	if err != nil {
		t.Fatal(err)
	}
	if c.Description != "d" || c.CVSSScore == nil || c.CWE != "CWE-1" {
		t.Errorf("record lost: %+v", c)
	}
	if !c.IsKEV || !c.KEVRansomware || c.KEVDateAdded != "2026-07-01" {
		t.Errorf("KEV status lost: %+v", c)
	}
	if c.EPSS == nil || c.EPSSPercentile == nil {
		t.Errorf("EPSS score lost: %+v", c)
	}
	if c.EnrichStatus != EnrichStatusNotFound || c.EnrichedAt != 7 {
		t.Errorf("status = %q at %d, want not_found at 7", c.EnrichStatus, c.EnrichedAt)
	}
}

func TestListKeywordMatchesLiteralText(t *testing.T) {
	s := openTemp(t)
	src := seedSource(t, s)
	for _, a := range []Article{
		{Title: "API_KEY rollout", Summary: "50% complete", CanonicalURL: "u1"},
		{Title: "API key rollout", Summary: "500 users", CanonicalURL: "u2"},
	} {
		a.SourceID, a.ContentHash = src, a.CanonicalURL
		if _, err := s.InsertArticle(a); err != nil {
			t.Fatal(err)
		}
	}
	for _, keyword := range []string{"api_key", "50%"} {
		got, err := s.ListArticles(ListFilter{Keyword: keyword})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Title != "API_KEY rollout" {
			t.Errorf("keyword %q matched %+v, want only API_KEY rollout", keyword, got)
		}
	}
}
