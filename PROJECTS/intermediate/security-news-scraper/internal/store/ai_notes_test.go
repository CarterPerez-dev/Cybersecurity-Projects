/*
©AngelaMos | 2026
ai_notes_test.go

Tests for which story an AI note belongs to when the clusters change

Tests:
  A note stays with its article, however the stories are grouped again
  A second note of the same provider on the same article replaces the first
  A digest lists the notes of a story from the oldest to the newest
  A note about an article that does not exist is refused
  An upgrade from notes per cluster keeps every note with its story

Connects to:
  ai_notes.go, 0004_ai_notes_by_article.sql - the code under test
  store_test.go - has openTemp and upgradeFrom
  digest_test.go, watch_test.go (store) - use the helpers of this file as well
*/

package store

import (
	"fmt"
	"testing"
)

func addArticles(t *testing.T, s *Store, n int) []int64 {
	t.Helper()
	src, err := s.UpsertSource(SourceInput{Name: "a", URL: "https://a/f", Type: "rss", Weight: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := s.CountArticles()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, n)
	for i := range ids {
		url := fmt.Sprintf("https://a/%d", stored+i)
		if ids[i], err = s.InsertArticle(Article{SourceID: src, CanonicalURL: url, ContentHash: url, Title: url}); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

func setStories(t *testing.T, s *Store, stories ...[]int64) {
	t.Helper()
	rows := make([]ClusterRow, len(stories))
	for i, members := range stories {
		rows[i] = ClusterRow{Key: fmt.Sprint(i), Members: members}
	}
	if err := s.ReplaceClusters(rows); err != nil {
		t.Fatal(err)
	}
}

func notesByFirstArticle(t *testing.T, s *Store) map[int64][]string {
	t.Helper()
	clusters, err := s.DigestClusters(0)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[int64][]string)
	for _, c := range clusters {
		for _, n := range c.Notes {
			out[c.Articles[0].ID] = append(out[c.Articles[0].ID], n.Provider+": "+n.Summary)
		}
	}
	return out
}

func addNote(t *testing.T, s *Store, articleID int64, provider, summary string, at int64) {
	t.Helper()
	if err := s.InsertAINote(AINote{ArticleID: articleID, Provider: provider, Summary: summary, AnglesJSON: "[]", Format: "blog", CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
}

func TestAINoteFollowsItsArticleThroughRebuilds(t *testing.T) {
	s := openTemp(t)
	ids := addArticles(t, s, 3)
	setStories(t, s, ids[:1], ids[1:2], ids[2:])
	addNote(t, s, ids[1], "qwen", "about the second story", 1)

	for _, stories := range [][][]int64{
		{ids[:1], ids[1:2], ids[2:]},
		{ids[2:], ids[1:2], ids[:1]},
		{ids[:1], ids[1:]},
	} {
		setStories(t, s, stories...)
		got := notesByFirstArticle(t, s)
		if len(got) != 1 || len(got[ids[1]]) != 1 {
			t.Errorf("notes = %v after regrouping into %v, want one on article %d", got, stories, ids[1])
		}
	}
}

func TestAINoteUpsertOverwrites(t *testing.T) {
	s := openTemp(t)
	ids := addArticles(t, s, 1)
	setStories(t, s, ids)
	addNote(t, s, ids[0], "qwen", "first", 1)
	addNote(t, s, ids[0], "qwen", "second", 2)
	if got := notesByFirstArticle(t, s)[ids[0]]; len(got) != 1 || got[0] != "qwen: second" {
		t.Errorf("notes = %q, want only the second one", got)
	}
}

func TestDigestListsNotesOldestFirst(t *testing.T) {
	s := openTemp(t)
	ids := addArticles(t, s, 2)
	setStories(t, s, ids)
	addNote(t, s, ids[0], "openai", "newest", 30)
	addNote(t, s, ids[1], "qwen", "oldest", 10)
	addNote(t, s, ids[1], "anthropic", "middle", 20)
	got := notesByFirstArticle(t, s)[ids[0]]
	want := []string{"qwen: oldest", "anthropic: middle", "openai: newest"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("notes = %q, want %q", got, want)
	}
}

func TestAINoteForeignKeyRejectsOrphan(t *testing.T) {
	s := openTemp(t)
	err := s.InsertAINote(AINote{ArticleID: 99, Provider: "qwen", AnglesJSON: "[]", Format: "blog", CreatedAt: 1})
	if err == nil {
		t.Error("insert for a nonexistent article should be rejected by the foreign key")
	}
}

func TestUpgradeKeepsNotesWithTheirStories(t *testing.T) {
	const versionWithNotesPerCluster = 3
	s := upgradeFrom(t, versionWithNotesPerCluster,
		`INSERT INTO sources (id, name, url, type) VALUES (1, 'a', 'https://a/f', 'rss')`,
		`INSERT INTO articles (id, source_id, canonical_url, content_hash) VALUES (7, 1, 'u7', 'h7'), (8, 1, 'u8', 'h8'), (9, 1, 'u9', 'h9')`,
		`INSERT INTO clusters (id, cluster_key) VALUES (1, 'x'), (2, 'y')`,
		`INSERT INTO cluster_members (cluster_id, article_id) VALUES (1, 7), (1, 8), (2, 9)`,
		`INSERT INTO ai_notes (cluster_id, provider, summary) VALUES (1, 'openai', 'paid'), (1, 'qwen', 'free'), (2, 'qwen', 'other story')`)
	setStories(t, s, []int64{9}, []int64{8})
	got := notesByFirstArticle(t, s)
	if len(got[8]) != 2 || len(got[9]) != 1 || got[9][0] != "qwen: other story" {
		t.Errorf("notes after article 7 aged out = %v, want two on article 8's story and one on article 9's", got)
	}
}
