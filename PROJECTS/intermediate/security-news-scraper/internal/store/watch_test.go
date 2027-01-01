/*
©AngelaMos | 2026
watch_test.go

Tests for which stories count as new, and for the life of an alert

Tests:
  NewlyFetchedClusters goes by fetch time, and DigestClusters by publish time
  WatchingSince returns the earliest start
  When stories grow or merge, sent wins over waiting, and KEV over other alerts
  A waiting alert expires with the last article of its story, a sent one stays

Connects to:
  watch.go (store), store.go - the code under test
  ai_notes_test.go, cve_test.go (store) - have the helpers for stories and CVEs
  store_test.go - has openTemp
*/

package store

import (
	"maps"
	"testing"
)

func TestNewlyFetchedClustersFiltersByFetchTimeNotPublishTime(t *testing.T) {
	s := openTemp(t)
	src, _ := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1, Enabled: true})

	aOld, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/old", ContentHash: "cold", TitleHash: "told", Title: "old", PublishedAt: 100, FetchedAt: 100})
	aRecent, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/recent", ContentHash: "crecent", TitleHash: "trecent", Title: "recently published, freshly fetched", PublishedAt: 940, FetchedAt: 1000})
	aFresh, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/fresh", ContentHash: "cfresh", TitleHash: "tfresh", Title: "fresh", PublishedAt: 1000, FetchedAt: 1000})

	if err := s.ReplaceClusters([]ClusterRow{
		{Key: "old", Members: []int64{aOld}, FirstSeen: 100, LastSeen: 100},
		{Key: "recent", Members: []int64{aRecent}, FirstSeen: 940, LastSeen: 940},
		{Key: "fresh", Members: []int64{aFresh}, FirstSeen: 1000, LastSeen: 1000},
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.NewlyFetchedClusters(1000)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range got {
		for _, a := range c.Articles {
			seen[a.CanonicalURL] = true
		}
	}
	if len(got) != 2 {
		t.Fatalf("newly fetched clusters = %d, want 2 (recent + fresh)", len(got))
	}
	if !seen["https://a/recent"] {
		t.Error("a story fetched this cycle whose publish time is just before the watermark must be surfaced by the fetch-time query")
	}
	if !seen["https://a/fresh"] {
		t.Error("the fresh story must be surfaced")
	}
	if seen["https://a/old"] {
		t.Error("a story fetched before the watermark must be excluded")
	}

	dig, err := s.DigestClusters(1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range dig {
		for _, a := range c.Articles {
			if a.CanonicalURL == "https://a/recent" {
				t.Error("this is the whole point of the separate query: the publish-time DigestClusters filter drops the recent-but-just-fetched story, so watch must use the fetch-time query instead")
			}
		}
	}
}

func TestNewlyFetchedClustersEmpty(t *testing.T) {
	s := openTemp(t)
	got, err := s.NewlyFetchedClusters(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no clusters on an empty store, got %d", len(got))
	}
}

func TestNewlyFetchedClustersAttachesCVEs(t *testing.T) {
	s := openTemp(t)
	src, _ := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1, Enabled: true})
	a1, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/1", ContentHash: "c1", TitleHash: "t1", Title: "kev story", PublishedAt: 5000, FetchedAt: 5000})
	addCVEs(t, s, "CVE-2026-9")
	enrich(t, s, "CVE-2026-9", 9.8, true, 1)
	if err := s.LinkArticleCVE(a1, "CVE-2026-9"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceClusters([]ClusterRow{{Key: "1", Members: []int64{a1}, FirstSeen: 5000, LastSeen: 5000}}); err != nil {
		t.Fatal(err)
	}

	got, err := s.NewlyFetchedClusters(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].CVEs) != 1 {
		t.Fatalf("want 1 cluster with 1 CVE, got %d clusters", len(got))
	}
	if !got[0].CVEs[0].IsKEV {
		t.Error("KEV flag should be attached to the newly fetched cluster")
	}
}

func TestWatchingSinceIsTheEarliestStart(t *testing.T) {
	s := openTemp(t)
	for _, tc := range []struct {
		name      string
		now, want int64
	}{
		{"first start", 2000, 2000},
		{"later cycle", 3000, 2000},
		{"clock was ahead at the first start", 1000, 1000},
	} {
		got, err := s.WatchingSince(tc.now)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s: WatchingSince(%d) = %d, want %d", tc.name, tc.now, got, tc.want)
		}
	}
}

func saveAlerts(t *testing.T, s *Store, alerts map[int64]Alert) {
	t.Helper()
	if err := s.SaveAlerts(alerts); err != nil {
		t.Fatal(err)
	}
}

func expectAlerts(t *testing.T, s *Store, want map[int64]Alert) {
	t.Helper()
	got, err := s.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("alerts = %+v, want %+v", got, want)
	}
}

func TestStoryHasOneAlertWhateverItsArticles(t *testing.T) {
	sent, waiting, sentAsKEV := Alert{}, Alert{Pending: true}, Alert{KEV: true}
	const older, newer, other = 1, 2, 3
	for _, tc := range []struct {
		name         string
		alerts, want map[int64]Alert
	}{
		{"a new article joins an alerted story", map[int64]Alert{older: sentAsKEV}, map[int64]Alert{older: sentAsKEV, newer: sentAsKEV}},
		{"a new article joins a story whose alert is waiting", map[int64]Alert{older: waiting}, map[int64]Alert{newer: waiting}},
		{"two stories merge, both alerts are waiting", map[int64]Alert{older: waiting, newer: waiting}, map[int64]Alert{newer: waiting}},
		{"two stories merge, one alert was sent", map[int64]Alert{older: waiting, newer: sent}, map[int64]Alert{older: sent, newer: sent}},
		{"two stories merge, one was sent as KEV", map[int64]Alert{older: sentAsKEV, newer: sent}, map[int64]Alert{older: sentAsKEV, newer: sentAsKEV}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTemp(t)
			addArticles(t, s, other)
			saveAlerts(t, s, tc.alerts)
			setStories(t, s, []int64{older, newer}, []int64{other})
			expectAlerts(t, s, tc.want)
		})
	}
}

func TestWaitingAlertExpiresWithTheLastArticleOfItsStory(t *testing.T) {
	sent, waiting := Alert{}, Alert{Pending: true}
	s := openTemp(t)
	ids := addArticles(t, s, 4)
	alive, gone, delivered := ids[:2], ids[2:3], ids[3:]
	setStories(t, s, alive, gone, delivered)
	saveAlerts(t, s, map[int64]Alert{alive[0]: waiting, alive[1]: waiting, gone[0]: waiting, delivered[0]: sent})

	setStories(t, s, alive[1:])
	for _, want := range []int{1, 0} {
		if expired, err := s.DropExpiredAlerts(); err != nil || expired != want {
			t.Errorf("%d alerts expired, %v; want %d", expired, err, want)
		}
	}
	expectAlerts(t, s, map[int64]Alert{alive[1]: waiting, delivered[0]: sent})
}
