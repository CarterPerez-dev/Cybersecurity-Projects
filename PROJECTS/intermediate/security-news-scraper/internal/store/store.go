/*
©AngelaMos | 2026
store.go

The SQLite store: saves what the feeds bring, and reads what the commands show

StoreFeed writes the articles of a feed and its new ETag in one transaction,
because an ETag without its articles would make the server answer 304 and hide
them. ReplaceClusters hands out the same cluster IDs again after every scrape,
so whatever has to last refers to an article. digest reads a story and all its
parts in one transaction for the same reason.

Key exports:
  Store, Open - The database, created or upgraded when it is opened
  UpsertSource, StoreFeed - Write a feed and what it brought
  ClusterCandidates, ReplaceClusters - What the clustering reads and writes
  DigestClusters, ListArticles, GetCVE - Read what the commands show
  DigestCluster, CVE - A story with all its parts, and a CVE with all details

Connects to:
  migrate.go, enrichment.go, watch.go (store), ai_notes.go - the rest of it
  ingest.go, rebuild.go - write the feeds and the clusters
  digest.go, ideate.go, tui.go, list.go (cmd), cve.go - read the store
*/

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	busyTimeout       = 5 * time.Second
	busyPause         = 10 * time.Millisecond
	primaryResultCode = 0xff
)

var dsnOptions = fmt.Sprintf(
	"?_txlock=immediate&_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)",
	busyTimeout.Milliseconds())

var ErrDuplicate = errors.New("store: article already exists")

type Store struct {
	writer
	db      *sql.DB
	version int
}

type writer struct {
	db interface {
		Exec(query string, args ...any) (sql.Result, error)
	}
}

type SourceInput struct {
	Name    string
	Title   string
	URL     string
	Type    string
	Weight  float64
	Tags    []string
	Enabled bool
}

type SourceRow struct {
	ID      int64
	Name    string
	Title   string
	URL     string
	Type    string
	Weight  float64
	Tags    []string
	Enabled bool
}

type Article struct {
	SourceID     int64
	CanonicalURL string
	ContentHash  string
	TitleHash    string
	Title        string
	Summary      string
	Body         string
	Author       string
	PublishedAt  int64
	FetchedAt    int64
}

type FetchState struct {
	ETag         string
	LastModified string
	LastFetched  int64
	LastStatus   int64
}

func Open(path string) (*Store, error) {
	file := url.URL{Path: path}
	db, err := sql.Open("sqlite", "file:"+file.EscapedPath()+dsnOptions)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	if err := connect(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %s: %w", path, err)
	}
	version, err := migrate(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{writer: writer{db: db}, db: db, version: version}, nil
}

func connect(db *sql.DB) error {
	deadline := time.Now().Add(busyTimeout)
	for {
		err := db.Ping()
		var se *sqlite.Error
		busy := errors.As(err, &se) && se.Code()&primaryResultCode == sqlite3.SQLITE_BUSY
		if !busy || time.Now().After(deadline) {
			return err
		}
		time.Sleep(busyPause)
	}
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Version() int { return s.version }
func (s *Store) DB() *sql.DB  { return s.db }

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = fn(tx); err == nil {
		err = tx.Commit()
	}
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *Store) UpsertSource(in SourceInput) (int64, error) {
	tags := strings.Join(in.Tags, ",")
	var id int64
	err := s.inTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`
			DELETE FROM fetch_state
			WHERE source_id IN (SELECT id FROM sources WHERE name = ? AND url <> ?)`,
			in.Name, in.URL,
		); err != nil {
			return err
		}
		return tx.QueryRow(`
			INSERT INTO sources (name, title, url, type, weight, tags, enabled)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET
				title = excluded.title, url = excluded.url, type = excluded.type,
				weight = excluded.weight, tags = excluded.tags, enabled = excluded.enabled
			RETURNING id`,
			in.Name, in.Title, in.URL, in.Type, in.Weight, tags, boolToInt(in.Enabled),
		).Scan(&id)
	})
	if err != nil {
		return 0, fmt.Errorf("upsert source %q: %w", in.Name, err)
	}
	return id, nil
}

func (s *Store) GetSourceByName(name string) (SourceRow, error) {
	var r SourceRow
	var tags string
	var enabled int
	err := s.db.QueryRow(`
		SELECT id, name, title, url, type, weight, tags, enabled
		FROM sources WHERE name = ?`, name,
	).Scan(&r.ID, &r.Name, &r.Title, &r.URL, &r.Type, &r.Weight, &tags, &enabled)
	if err != nil {
		return SourceRow{}, fmt.Errorf("get source %q: %w", name, err)
	}
	if tags != "" {
		r.Tags = strings.Split(tags, ",")
	}
	r.Enabled = enabled != 0
	return r, nil
}

type FeedItem struct {
	Article  Article
	Anchored *Article
	CVEs     []string
}

type FeedCounts struct {
	New        int
	Duplicates int
	CVEs       int
}

func (s *Store) StoreFeed(ctx context.Context, sourceID int64, items []FeedItem, state FetchState) (FeedCounts, error) {
	var counts FeedCounts
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w := writer{db: tx}
		for _, item := range items {
			article, err := atItsOwnAddress(tx, item)
			if err != nil {
				return err
			}
			id, err := w.InsertArticle(article)
			if errors.Is(err, ErrDuplicate) {
				counts.Duplicates++
				continue
			}
			if err != nil {
				return err
			}
			counts.New++
			for _, cveID := range item.CVEs {
				if err := w.UpsertCVEStub(cveID); err != nil {
					return err
				}
				if err := w.LinkArticleCVE(id, cveID); err != nil {
					return err
				}
				counts.CVEs++
			}
		}
		return w.UpsertFetchState(sourceID, state)
	})
	if err != nil {
		return FeedCounts{}, fmt.Errorf("store feed: %w", err)
	}
	return counts, nil
}

func atItsOwnAddress(tx *sql.Tx, item FeedItem) (Article, error) {
	if item.Anchored == nil {
		return item.Article, nil
	}
	var needsAnchor bool
	if err := tx.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM articles
			WHERE canonical_url = ? OR (canonical_url = ? AND title_hash <> ?)
		)`, item.Anchored.CanonicalURL, item.Article.CanonicalURL, item.Article.TitleHash,
	).Scan(&needsAnchor); err != nil {
		return Article{}, fmt.Errorf("look up %q: %w", item.Article.CanonicalURL, err)
	}
	if needsAnchor {
		return *item.Anchored, nil
	}
	return item.Article, nil
}

func (w writer) InsertArticle(a Article) (int64, error) {
	res, err := w.db.Exec(`
		INSERT INTO articles
			(source_id, canonical_url, content_hash, title_hash, title, summary, body, author, published_at, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.SourceID, a.CanonicalURL, a.ContentHash, a.TitleHash, a.Title, a.Summary, a.Body,
		a.Author, a.PublishedAt, a.FetchedAt,
	)
	if err != nil {
		var se *sqlite.Error
		if errors.As(err, &se) && se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
			return 0, ErrDuplicate
		}
		return 0, fmt.Errorf("insert article %q: %w", a.CanonicalURL, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("insert article %q: last insert id: %w", a.CanonicalURL, err)
	}
	return id, nil
}

func (s *Store) CountArticles() (int, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM articles`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count articles: %w", err)
	}
	return n, nil
}

func (s *Store) GetFetchState(sourceID int64) (FetchState, bool, error) {
	var fs FetchState
	err := s.db.QueryRow(`
		SELECT etag, last_modified, last_fetched, last_status
		FROM fetch_state WHERE source_id = ?`, sourceID,
	).Scan(&fs.ETag, &fs.LastModified, &fs.LastFetched, &fs.LastStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return FetchState{}, false, nil
	}
	if err != nil {
		return FetchState{}, false, fmt.Errorf("get fetch_state %d: %w", sourceID, err)
	}
	return fs, true, nil
}

func (w writer) UpsertFetchState(sourceID int64, fs FetchState) error {
	_, err := w.db.Exec(`
		INSERT INTO fetch_state (source_id, etag, last_modified, last_fetched, last_status)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(source_id) DO UPDATE SET
			etag = excluded.etag, last_modified = excluded.last_modified,
			last_fetched = excluded.last_fetched, last_status = excluded.last_status`,
		sourceID, fs.ETag, fs.LastModified, fs.LastFetched, fs.LastStatus,
	)
	if err != nil {
		return fmt.Errorf("upsert fetch_state %d: %w", sourceID, err)
	}
	return nil
}

type CVE struct {
	ID             string
	Description    string
	CVSSScore      *float64
	CVSSVersion    string
	CVSSSeverity   string
	CVSSVector     string
	CWE            string
	IsKEV          bool
	KEVDateAdded   string
	KEVRansomware  bool
	EPSS           *float64
	EPSSPercentile *float64
	Published      string
	Modified       string
	EnrichedAt     int64
	EnrichStatus   string
}

type ArticleSummary struct {
	ID           int64
	SourceName   string
	Title        string
	CanonicalURL string
	PublishedAt  int64
}

type ListFilter struct {
	Source  string
	Since   int64
	MinCVSS float64
	KEV     bool
	Keyword string
	Limit   int
}

func (s *Store) GetCVE(id string) (CVE, error) {
	var c CVE
	var isKEV, ransomware int
	err := s.db.QueryRow(`
		SELECT id, description, cvss_score, cvss_version, cvss_severity, cvss_vector,
			cwe, is_kev, kev_date_added, kev_ransomware, epss, epss_percentile,
			nvd_published, nvd_modified, enriched_at, enrich_status
		FROM cves WHERE id = ?`, id,
	).Scan(&c.ID, &c.Description, &c.CVSSScore, &c.CVSSVersion, &c.CVSSSeverity, &c.CVSSVector,
		&c.CWE, &isKEV, &c.KEVDateAdded, &ransomware, &c.EPSS, &c.EPSSPercentile,
		&c.Published, &c.Modified, &c.EnrichedAt, &c.EnrichStatus)
	if err != nil {
		return CVE{}, fmt.Errorf("get cve %q: %w", id, err)
	}
	c.IsKEV = isKEV != 0
	c.KEVRansomware = ransomware != 0
	return c, nil
}

func (s *Store) ArticlesForCVE(id string) ([]ArticleSummary, error) {
	rows, err := s.db.Query(`
		SELECT a.id, s.name, a.title, a.canonical_url, a.published_at
		FROM article_cves ac
		JOIN articles a ON a.id = ac.article_id
		JOIN sources s ON s.id = a.source_id
		WHERE ac.cve_id = ?
		ORDER BY COALESCE(NULLIF(a.published_at, 0), a.fetched_at) DESC`, id)
	if err != nil {
		return nil, fmt.Errorf("articles for cve %q: %w", id, err)
	}
	defer rows.Close()
	return scanArticleSummaries(rows)
}

type DigestArticle struct {
	ID           int64
	SourceName   string
	SourceWeight float64
	Title        string
	CanonicalURL string
	PublishedAt  int64
	FetchedAt    int64
}

func (a DigestArticle) storyTime() int64 {
	if a.PublishedAt != 0 {
		return a.PublishedAt
	}
	return a.FetchedAt
}

func (a DigestArticle) NewerThan(b DigestArticle) bool {
	if at, bt := a.storyTime(), b.storyTime(); at != bt {
		return at > bt
	}
	return a.ID < b.ID
}

type DigestCVE struct {
	ID        string
	CVSSScore *float64
	EPSS      *float64
	IsKEV     bool
}

type DigestCluster struct {
	ClusterID int64
	Key       string
	Size      int
	FirstSeen int64
	LastSeen  int64
	Articles  []DigestArticle
	CVEs      []DigestCVE
	Notes     []AINote
}

func (c DigestCluster) OutletCount() int {
	outlets := make(map[string]struct{}, len(c.Articles))
	for _, a := range c.Articles {
		outlets[a.SourceName] = struct{}{}
	}
	return len(outlets)
}

func (s *Store) DigestClusters(since int64) ([]DigestCluster, error) {
	return s.digest(`
		SELECT id, cluster_key, size, first_seen, last_seen
		FROM clusters WHERE last_seen >= ? ORDER BY id`, since)
}

func (s *Store) digest(clusterQuery string, since int64) ([]DigestCluster, error) {
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("digest: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	byID, order, err := digestClusterRows(tx, clusterQuery, since)
	if err != nil {
		return nil, err
	}
	for _, attach := range []func(*sql.Tx, map[int64]*DigestCluster) error{
		digestAttachArticles, digestAttachCVEs, digestAttachNotes,
	} {
		if err := attach(tx, byID); err != nil {
			return nil, err
		}
	}
	out := make([]DigestCluster, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out, nil
}

func digestClusterRows(tx *sql.Tx, query string, since int64) (map[int64]*DigestCluster, []int64, error) {
	rows, err := tx.Query(query, since)
	if err != nil {
		return nil, nil, fmt.Errorf("digest clusters: %w", err)
	}
	defer rows.Close()
	return scanClusterRows(rows)
}

func scanClusterRows(rows *sql.Rows) (map[int64]*DigestCluster, []int64, error) {
	byID := make(map[int64]*DigestCluster)
	var order []int64
	for rows.Next() {
		var dc DigestCluster
		if err := rows.Scan(&dc.ClusterID, &dc.Key, &dc.Size, &dc.FirstSeen, &dc.LastSeen); err != nil {
			return nil, nil, fmt.Errorf("scan cluster rows: %w", err)
		}
		clone := dc
		byID[dc.ClusterID] = &clone
		order = append(order, dc.ClusterID)
	}
	return byID, order, rows.Err()
}

func digestAttachArticles(tx *sql.Tx, byID map[int64]*DigestCluster) error {
	rows, err := tx.Query(`
		SELECT cm.cluster_id, a.id, s.name, s.weight, a.title, a.canonical_url, a.published_at, a.fetched_at
		FROM cluster_members cm
		JOIN articles a ON a.id = cm.article_id
		JOIN sources s ON s.id = a.source_id
		ORDER BY cm.cluster_id, a.id`)
	if err != nil {
		return fmt.Errorf("digest articles: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var clusterID int64
		var a DigestArticle
		if err := rows.Scan(&clusterID, &a.ID, &a.SourceName, &a.SourceWeight, &a.Title, &a.CanonicalURL, &a.PublishedAt, &a.FetchedAt); err != nil {
			return fmt.Errorf("digest articles: scan: %w", err)
		}
		if dc, ok := byID[clusterID]; ok {
			dc.Articles = append(dc.Articles, a)
		}
	}
	return rows.Err()
}

func digestAttachCVEs(tx *sql.Tx, byID map[int64]*DigestCluster) error {
	rows, err := tx.Query(`
		SELECT DISTINCT cm.cluster_id, c.id, c.cvss_score, c.epss, c.is_kev
		FROM cluster_members cm
		JOIN article_cves ac ON ac.article_id = cm.article_id
		JOIN cves c ON c.id = ac.cve_id
		ORDER BY cm.cluster_id, c.id`)
	if err != nil {
		return fmt.Errorf("digest cves: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var clusterID int64
		var v DigestCVE
		var isKEV int
		if err := rows.Scan(&clusterID, &v.ID, &v.CVSSScore, &v.EPSS, &isKEV); err != nil {
			return fmt.Errorf("digest cves: scan: %w", err)
		}
		v.IsKEV = isKEV != 0
		if dc, ok := byID[clusterID]; ok {
			dc.CVEs = append(dc.CVEs, v)
		}
	}
	return rows.Err()
}

func (w writer) UpsertCVEStub(id string) error {
	_, err := w.db.Exec(`INSERT INTO cves (id) VALUES (?) ON CONFLICT(id) DO NOTHING`, id)
	if err != nil {
		return fmt.Errorf("upsert cve %q: %w", id, err)
	}
	return nil
}

func (w writer) LinkArticleCVE(articleID int64, cveID string) error {
	_, err := w.db.Exec(`
		INSERT INTO article_cves (article_id, cve_id) VALUES (?, ?)
		ON CONFLICT(article_id, cve_id) DO NOTHING`, articleID, cveID)
	if err != nil {
		return fmt.Errorf("link article %d cve %q: %w", articleID, cveID, err)
	}
	return nil
}

type CandidateArticle struct {
	ID       int64
	SourceID int64
	Title    string
	Time     int64
}

type ClusterRow struct {
	Key       string
	Members   []int64
	FirstSeen int64
	LastSeen  int64
}

func (s *Store) ClusterCandidates(since int64) ([]CandidateArticle, error) {
	rows, err := s.db.Query(`
		SELECT id, source_id, title, COALESCE(NULLIF(published_at, 0), fetched_at) AS t
		FROM articles
		WHERE published_at >= ? OR fetched_at >= ?
		ORDER BY id`, since, since)
	if err != nil {
		return nil, fmt.Errorf("cluster candidates: %w", err)
	}
	defer rows.Close()

	var out []CandidateArticle
	for rows.Next() {
		var c CandidateArticle
		if err := rows.Scan(&c.ID, &c.SourceID, &c.Title, &c.Time); err != nil {
			return nil, fmt.Errorf("cluster candidates: scan: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ArticleCVEMap() (map[int64][]string, error) {
	rows, err := s.db.Query(`SELECT article_id, cve_id FROM article_cves`)
	if err != nil {
		return nil, fmt.Errorf("article cve map: %w", err)
	}
	defer rows.Close()

	out := make(map[int64][]string)
	for rows.Next() {
		var articleID int64
		var cveID string
		if err := rows.Scan(&articleID, &cveID); err != nil {
			return nil, fmt.Errorf("article cve map: scan: %w", err)
		}
		out[articleID] = append(out[articleID], cveID)
	}
	return out, rows.Err()
}

func (s *Store) ReplaceClusters(rows []ClusterRow) error {
	err := s.inTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM cluster_members`); err != nil {
			return fmt.Errorf("clear members: %w", err)
		}
		if _, err := tx.Exec(`DELETE FROM clusters`); err != nil {
			return fmt.Errorf("clear clusters: %w", err)
		}
		for _, r := range rows {
			if err := insertCluster(tx, r); err != nil {
				return err
			}
		}
		return shareAlertsWithinClusters(tx)
	})
	if err != nil {
		return fmt.Errorf("replace clusters: %w", err)
	}
	return nil
}

func insertCluster(tx *sql.Tx, r ClusterRow) error {
	var clusterID int64
	if err := tx.QueryRow(`
		INSERT INTO clusters (cluster_key, first_seen, last_seen, size)
		VALUES (?, ?, ?, ?) RETURNING id`,
		r.Key, r.FirstSeen, r.LastSeen, len(r.Members),
	).Scan(&clusterID); err != nil {
		return fmt.Errorf("insert cluster %q: %w", r.Key, err)
	}
	for _, articleID := range r.Members {
		if _, err := tx.Exec(`
			INSERT INTO cluster_members (cluster_id, article_id) VALUES (?, ?)`,
			clusterID, articleID,
		); err != nil {
			return fmt.Errorf("insert member %d: %w", articleID, err)
		}
	}
	return nil
}

func (s *Store) ListArticles(f ListFilter) ([]ArticleSummary, error) {
	query := `
		SELECT a.id, s.name, a.title, a.canonical_url, a.published_at
		FROM articles a
		JOIN sources s ON s.id = a.source_id
		WHERE 1 = 1`
	var args []any

	if f.Source != "" {
		query += ` AND s.name = ?`
		args = append(args, f.Source)
	}
	if f.Since > 0 {
		query += ` AND COALESCE(NULLIF(a.published_at, 0), a.fetched_at) >= ?`
		args = append(args, f.Since)
	}
	if f.Keyword != "" {
		query += ` AND (a.title LIKE ? OR a.summary LIKE ?)`
		like := "%" + f.Keyword + "%"
		args = append(args, like, like)
	}
	if f.MinCVSS > 0 {
		query += ` AND EXISTS (
			SELECT 1 FROM article_cves ac JOIN cves c ON c.id = ac.cve_id
			WHERE ac.article_id = a.id AND c.cvss_score >= ?)`
		args = append(args, f.MinCVSS)
	}
	if f.KEV {
		query += ` AND EXISTS (
			SELECT 1 FROM article_cves ac JOIN cves c ON c.id = ac.cve_id
			WHERE ac.article_id = a.id AND c.is_kev = 1)`
	}
	query += ` ORDER BY COALESCE(NULLIF(a.published_at, 0), a.fetched_at) DESC`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list articles: %w", err)
	}
	defer rows.Close()
	return scanArticleSummaries(rows)
}

func scanArticleSummaries(rows *sql.Rows) ([]ArticleSummary, error) {
	var out []ArticleSummary
	for rows.Next() {
		var a ArticleSummary
		if err := rows.Scan(&a.ID, &a.SourceName, &a.Title, &a.CanonicalURL, &a.PublishedAt); err != nil {
			return nil, fmt.Errorf("scan article summary: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
