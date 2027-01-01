/*
©AngelaMos | 2026
store_test.go

Tests for opening and upgrading the database, and for storing feeds

openTemp gives a test an empty store. upgradeFrom builds a database with an
older schema and opens it, which runs the missing migrations.

Tests:
  Several connections open a new, an empty, or an old file at the same moment
  A store of a newer build is refused, and any file name can be opened
  A transaction may read first and write later
  A feed is stored completely or not at all
  A source loses its ETag only when its address changes
  An upgrade turns publish times in the future into the fetch time
  The same address is stored once

Connects to:
  store.go, migrate.go - the code under test
  ai_notes_test.go, cve_test.go (store), digest_test.go and others - use openTemp
*/

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "test.db"))
}

func upgradeFrom(t *testing.T, version int, content ...string) *Store {
	t.Helper()
	return openAt(t, oldDatabase(t, version, content...))
}

func oldDatabase(t *testing.T, version int, content ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path+dsnOptions)
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	script := []string{`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL DEFAULT 0)`}
	for _, m := range migrations[:version] {
		script = append(script, m.sql, fmt.Sprintf(`INSERT INTO schema_migrations (version) VALUES (%d)`, m.version))
	}
	for _, statement := range append(script, content...) {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func openWhileLocked(t *testing.T, path string, processes int, release func(lock *sql.Tx) error) []error {
	t.Helper()
	const untilAllWait = 100 * time.Millisecond
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lock, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, processes)
	for range processes {
		go func() {
			s, err := Open(path)
			if err == nil {
				err = s.Close()
			}
			opened <- err
		}()
	}
	time.Sleep(untilAllWait)
	if err := release(lock); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, processes)
	for i := range errs {
		errs[i] = <-opened
	}
	return errs
}

func TestProcessesThatOpenAStoreAtTheSameMomentAllSucceed(t *testing.T) {
	for name, path := range map[string]string{
		"new database":       filepath.Join(t.TempDir(), "new.db"),
		"without tables":     oldDatabase(t, 0),
		"with an old schema": oldDatabase(t, 3),
	} {
		for _, err := range openWhileLocked(t, path, 3, (*sql.Tx).Rollback) {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

func TestStoreOfANewerBuildIsRefused(t *testing.T) {
	const newerBuild = `INSERT INTO schema_migrations (version) VALUES (9999)`
	upgradedMeanwhile := func(lock *sql.Tx) error {
		if _, err := lock.Exec(newerBuild); err != nil {
			return err
		}
		return lock.Commit()
	}
	for name, err := range map[string]error{
		"already upgraded":               openWhileLocked(t, oldDatabase(t, 3, newerBuild), 1, (*sql.Tx).Rollback)[0],
		"upgraded while this one waited": openWhileLocked(t, oldDatabase(t, 3), 1, upgradedMeanwhile)[0],
	} {
		if err == nil || !strings.Contains(err.Error(), "version 9999 is newer") {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
}

func TestMigrateAppliesLatest(t *testing.T) {
	s := openTemp(t)
	if s.Version() < 1 {
		t.Fatalf("schema version = %d, want >= 1", s.Version())
	}
	var n int
	if err := s.DB().QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='articles'`,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Error("articles table not created by migration")
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idem.db")
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v1 := s1.Version()
	_ = s1.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if s2.Version() != v1 {
		t.Errorf("reopen version = %d, want %d", s2.Version(), v1)
	}
}

func TestOpenUsesThePathAsGiven(t *testing.T) {
	for _, name := range []string{"plain.db", "my#news.db", "what?.db", "a%20b.db", "with space.db", "névé.db"} {
		path := filepath.Join(t.TempDir(), name)
		s, err := Open(path)
		if err != nil {
			t.Errorf("Open(%q): %v", name, err)
			continue
		}
		_ = s.Close()
		if _, err := os.Stat(path); err != nil {
			t.Errorf("Open(%q) created another file: %v", name, err)
		}
	}
}

func TestTransactionMayReadBeforeItWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	daemon, command := openAt(t, path), openAt(t, path)

	other := make(chan error, 1)
	err := daemon.inTx(t.Context(), func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sources`).Scan(&n); err != nil {
			return err
		}
		go func() {
			_, err := command.UpsertSource(SourceInput{Name: "command", URL: "u", Type: "rss"})
			other <- err
		}()
		select {
		case err := <-other:
			other <- err
		case <-time.After(50 * time.Millisecond):
		}
		_, err := tx.Exec(`INSERT INTO sources (name, url, type) VALUES ('daemon', 'u', 'rss')`)
		return err
	})
	if err != nil {
		t.Errorf("the transaction lost against a write from another process: %v", err)
	}
	if err := <-other; err != nil {
		t.Errorf("the other process could not write afterwards: %v", err)
	}
}

func feedItems(sourceID int64) []FeedItem {
	return []FeedItem{
		{Article: Article{SourceID: sourceID, CanonicalURL: "https://a/1", ContentHash: "h1"}, CVEs: []string{"CVE-2026-0001", "CVE-2026-0002"}},
		{Article: Article{SourceID: sourceID, CanonicalURL: "https://a/2", ContentHash: "h2"}},
	}
}

func TestStoreFeedCountsWhatItStored(t *testing.T) {
	s := openTemp(t)
	src := seedSource(t, s)
	state := FetchState{ETag: `"v1"`}
	first, err := s.StoreFeed(t.Context(), src, feedItems(src), state)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.StoreFeed(t.Context(), src, feedItems(src), state)
	if err != nil {
		t.Fatal(err)
	}
	if first != (FeedCounts{New: 2, CVEs: 2}) || again != (FeedCounts{Duplicates: 2}) {
		t.Errorf("counts = %+v, then %+v", first, again)
	}
	if got, _, _ := s.GetFetchState(src); got != state {
		t.Errorf("fetch state = %+v, want %+v", got, state)
	}
}

func TestStoreFeedKeepsNothingWhenAWriteFails(t *testing.T) {
	for _, table := range []string{"articles", "cves", "article_cves", "fetch_state"} {
		t.Run(table, func(t *testing.T) {
			s := openTemp(t)
			src := seedSource(t, s)
			if _, err := s.DB().Exec(`CREATE TRIGGER disk_full BEFORE INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			if _, err := s.StoreFeed(t.Context(), src, feedItems(src), FetchState{ETag: `"v1"`}); err == nil {
				t.Fatal("a failed write was not reported")
			}
			if _, err := s.DB().Exec(`DROP TRIGGER disk_full`); err != nil {
				t.Fatal(err)
			}
			if n, _ := s.CountArticles(); n != 0 {
				t.Errorf("%d articles were stored", n)
			}
			if _, saved, _ := s.GetFetchState(src); saved {
				t.Error("the validators were saved, so the feed would answer 304 and never be read again")
			}
		})
	}
}

func TestStoreFeedStopsWithItsContext(t *testing.T) {
	s := openTemp(t)
	src := seedSource(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.StoreFeed(ctx, src, feedItems(src), FetchState{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context canceled", err)
	}
	if n, _ := s.CountArticles(); n != 0 {
		t.Errorf("%d articles were stored after the cancellation", n)
	}
}

func TestSourceRoundTrip(t *testing.T) {
	s := openTemp(t)
	id, err := s.UpsertSource(SourceInput{
		Name: "krebs", Title: "Krebs", URL: "https://krebsonsecurity.com/feed/",
		Type: "rss", Weight: 1.0, Tags: []string{"news"}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertSource: %v", err)
	}
	row, err := s.GetSourceByName("krebs")
	if err != nil {
		t.Fatalf("GetSourceByName: %v", err)
	}
	if row.ID != id || row.Weight != 1.0 || !row.Enabled || len(row.Tags) != 1 {
		t.Errorf("round trip mismatch: %+v", row)
	}

	id2, err := s.UpsertSource(SourceInput{
		Name: "krebs", Title: "Krebs Updated", URL: "https://krebsonsecurity.com/feed/",
		Type: "rss", Weight: 0.9, Tags: []string{"news"}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	if id2 != id {
		t.Errorf("upsert should keep id %d, got %d", id, id2)
	}
	row2, _ := s.GetSourceByName("krebs")
	if row2.Title != "Krebs Updated" || row2.Weight != 0.9 {
		t.Errorf("upsert did not update fields: %+v", row2)
	}
}

func TestSourceKeepsItsValidatorsOnlyWithItsURL(t *testing.T) {
	s := openTemp(t)
	in := SourceInput{Name: "news", URL: "https://a/feed", Type: "rss", Weight: 1}
	id, err := s.UpsertSource(in)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.UpsertSource(SourceInput{Name: "other", URL: "https://b/feed", Type: "rss"})
	if err != nil {
		t.Fatal(err)
	}
	saved := FetchState{ETag: `"v1"`, LastModified: "Wed, 01 Jul 2026 00:00:00 GMT", LastFetched: 1, LastStatus: 200}
	for _, source := range []int64{id, other} {
		if err := s.UpsertFetchState(source, saved); err != nil {
			t.Fatal(err)
		}
	}

	reweighted, moved := in, in
	reweighted.Weight = 0.5
	moved.URL = "https://a/security"
	for _, step := range []struct {
		name string
		in   SourceInput
		want FetchState
	}{
		{"weight changed", reweighted, saved},
		{"URL changed", moved, FetchState{}},
	} {
		if got, err := s.UpsertSource(step.in); err != nil || got != id {
			t.Fatalf("%s: id %d, %v", step.name, got, err)
		}
		if got, _, err := s.GetFetchState(id); err != nil || got != step.want {
			t.Errorf("%s: fetch state = %+v, %v; want %+v", step.name, got, err, step.want)
		}
	}
	if got, _, err := s.GetFetchState(other); err != nil || got != saved {
		t.Errorf("fetch state of the other source = %+v, %v; want %+v", got, err, saved)
	}
}

func TestUpgradeMovesFuturePublishTimesToTheFetchTime(t *testing.T) {
	const versionWithFuturePublishTimes = 6
	s := upgradeFrom(t, versionWithFuturePublishTimes,
		`INSERT INTO sources (id, name, url, type) VALUES (1, 'a', 'https://a/f', 'rss')`,
		`INSERT INTO articles (source_id, canonical_url, content_hash, published_at, fetched_at)
			VALUES (1, 'future', 'h1', 9000, 500), (1, 'past', 'h2', 100, 500), (1, 'undated', 'h3', 0, 500)`)
	articles, err := s.ListArticles(ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, a := range articles {
		got[a.CanonicalURL] = a.PublishedAt
	}
	if want := map[string]int64{"future": 500, "past": 100, "undated": 0}; !maps.Equal(got, want) {
		t.Errorf("publish times = %v, want %v", got, want)
	}
}

func TestArticleUniqueConstraint(t *testing.T) {
	s := openTemp(t)
	srcID, err := s.UpsertSource(SourceInput{
		Name: "krebs", URL: "https://krebsonsecurity.com/feed/", Type: "rss", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := Article{
		SourceID: srcID, CanonicalURL: "https://krebsonsecurity.com/post-1",
		ContentHash: "hash-1", Title: "Post 1", PublishedAt: 100, FetchedAt: 200,
	}
	if _, err := s.InsertArticle(a); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if _, err := s.InsertArticle(a); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate insert: got %v, want ErrDuplicate", err)
	}

	n, err := s.CountArticles()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("article count = %d, want 1 (dup rejected)", n)
	}
}
