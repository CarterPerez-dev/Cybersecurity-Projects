// ©AngelaMos | 2026
// cve_test.go

package store

import (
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

func TestNeverEnrichedCVEsComeBeforeStaleOnes(t *testing.T) {
	s := openTemp(t)
	addCVEs(t, s, "CVE-2020-0001", "CVE-2020-0002", "CVE-2026-0001", "CVE-2026-0002")
	enrich(t, s, "CVE-2020-0001", 5.0, false, 200)
	enrich(t, s, "CVE-2020-0002", 5.0, false, 100)
	got, err := s.CVEsNeedingEnrichment(99999, 3600, 1800)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2026-0002", "CVE-2026-0001", "CVE-2020-0002", "CVE-2020-0001"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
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
		got, err := s.CVEsNeedingEPSS(tc.now, 3600, 1800)
		if err != nil {
			t.Fatal(err)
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
