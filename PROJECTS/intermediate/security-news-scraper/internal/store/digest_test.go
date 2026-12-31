/*
©AngelaMos | 2026
digest_test.go

Tests for reading the stories together with their articles and CVEs

Tests:
  Every article and CVE comes with its own story, and a shared CVE only once
  A digest is one snapshot while another connection rebuilds the clusters
  It does not wait for a connection that is writing
  A story whose last article is older than since is left out

Connects to:
  store.go - the code under test
  store_test.go, ai_notes_test.go, cve_test.go (store) - have the helpers
*/

package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestDigestClustersAggregates(t *testing.T) {
	s := openTemp(t)

	src1, _ := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1.0, Enabled: true})
	src2, _ := s.UpsertSource(SourceInput{Name: "b", URL: "https://b/f", Type: "rss", Weight: 0.8, Enabled: true})

	a1, _ := s.InsertArticle(Article{SourceID: src1, CanonicalURL: "https://a/1", ContentHash: "c1", TitleHash: "t1", Title: "Story one", PublishedAt: 1000})
	a2, _ := s.InsertArticle(Article{SourceID: src2, CanonicalURL: "https://b/1", ContentHash: "c2", TitleHash: "t2", Title: "Story two", PublishedAt: 2000})

	addCVEs(t, s, "CVE-2026-1")
	enrich(t, s, "CVE-2026-1", 9.8, true, 1)
	if err := s.LinkArticleCVE(a1, "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkArticleCVE(a2, "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}

	if err := s.ReplaceClusters([]ClusterRow{
		{Key: "1", Members: []int64{a1, a2}, FirstSeen: 1000, LastSeen: 2000},
	}); err != nil {
		t.Fatal(err)
	}

	clusters, err := s.DigestClusters(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(clusters) != 1 {
		t.Fatalf("clusters = %d, want 1", len(clusters))
	}
	c := clusters[0]
	if len(c.Articles) != 2 || c.OutletCount() != 2 {
		t.Errorf("articles = %d from %d outlets, want 2 from 2", len(c.Articles), c.OutletCount())
	}
	if len(c.CVEs) != 1 {
		t.Fatalf("cves = %d, want 1 (deduped across both articles)", len(c.CVEs))
	}
	if !c.CVEs[0].IsKEV || c.CVEs[0].CVSSScore == nil || *c.CVEs[0].CVSSScore != 9.8 {
		t.Errorf("cve signals not aggregated: %+v", c.CVEs[0])
	}
}

func TestDigestClustersAttachToCorrectCluster(t *testing.T) {
	s := openTemp(t)
	src, _ := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1, Enabled: true})

	a1, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/1", ContentHash: "c1", TitleHash: "t1", Title: "one"})
	a2, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/2", ContentHash: "c2", TitleHash: "t2", Title: "two"})

	for _, id := range []string{"CVE-2026-1", "CVE-2026-2"} {
		if err := s.UpsertCVEStub(id); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.LinkArticleCVE(a1, "CVE-2026-1")
	_ = s.LinkArticleCVE(a2, "CVE-2026-2")

	if err := s.ReplaceClusters([]ClusterRow{
		{Key: "1", Members: []int64{a1}, FirstSeen: 1000, LastSeen: 1000},
		{Key: "2", Members: []int64{a2}, FirstSeen: 2000, LastSeen: 2000},
	}); err != nil {
		t.Fatal(err)
	}

	clusters, err := s.DigestClusters(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(clusters) != 2 {
		t.Fatalf("clusters = %d, want 2", len(clusters))
	}
	byArticle := map[int64]DigestCluster{}
	for _, c := range clusters {
		if len(c.Articles) != 1 || len(c.CVEs) != 1 {
			t.Fatalf("cluster %d: articles=%d cves=%d, want 1/1", c.ClusterID, len(c.Articles), len(c.CVEs))
		}
		byArticle[c.Articles[0].ID] = c
	}
	if byArticle[a1].CVEs[0].ID != "CVE-2026-1" || byArticle[a2].CVEs[0].ID != "CVE-2026-2" {
		t.Error("CVEs attached to the wrong cluster")
	}
}

func TestDigestIsOneSnapshotWhileClustersAreRebuilt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	daemon, reader := openAt(t, path), openAt(t, path)
	daemon.DB().SetMaxOpenConns(1)
	if _, err := daemon.DB().Exec(`PRAGMA synchronous = OFF`); err != nil {
		t.Fatal(err)
	}
	ids := addArticles(t, daemon, 2)
	first := ClusterRow{Key: fmt.Sprint(ids[0]), Members: ids[:1]}
	second := ClusterRow{Key: fmt.Sprint(ids[1]), Members: ids[1:]}
	generations := [][]ClusterRow{{first, second}, {second, first}}

	stop := make(chan struct{})
	var rebuilds sync.WaitGroup
	defer rebuilds.Wait()
	defer close(stop)
	rebuilds.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := daemon.ReplaceClusters(generations[i%2]); err != nil {
				t.Errorf("rebuild: %v", err)
				return
			}
		}
	})
	for range 1000 {
		clusters, err := reader.DigestClusters(0)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clusters {
			if len(c.Articles) != 1 || fmt.Sprint(c.Articles[0].ID) != c.Key {
				t.Fatalf("the story of article %s came with the articles %+v", c.Key, c.Articles)
			}
		}
	}
}

func TestDigestDoesNotWaitForAWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	daemon, reader := openAt(t, path), openAt(t, path)
	err := daemon.inTx(t.Context(), func(*sql.Tx) error {
		_, err := reader.DigestClusters(0)
		return err
	})
	if err != nil {
		t.Errorf("reading during a write transaction: %v", err)
	}
}

func TestDigestClustersSinceFilter(t *testing.T) {
	s := openTemp(t)
	src, _ := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1, Enabled: true})
	a1, _ := s.InsertArticle(Article{SourceID: src, CanonicalURL: "https://a/1", ContentHash: "c1", TitleHash: "t1", Title: "old"})
	if err := s.ReplaceClusters([]ClusterRow{{Key: "1", Members: []int64{a1}, FirstSeen: 500, LastSeen: 500}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DigestClusters(1000); len(got) != 0 {
		t.Errorf("cluster with last_seen 500 should be excluded by since=1000, got %d", len(got))
	}
	if got, _ := s.DigestClusters(0); len(got) != 1 {
		t.Errorf("since=0 should include it, got %d", len(got))
	}
}
