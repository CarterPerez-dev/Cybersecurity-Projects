/*
©AngelaMos | 2026
rank_test.go

Tests for the score, the order of the stories, and the watchlist

Tests:
  A fresh story about an exploited CVE beats an old and quiet one
  Recency halves with every half-life
  Velocity needs two outlets, and a follow-up by the same one adds nothing
  A watchlist term matches where a word starts, and never half a number
  A term does not match across two headlines

Connects to:
  rank.go - the code under test
  config.go - Default has the weights
*/

package rank

import (
	"math"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

func f(v float64) *float64 { return &v }

func TestScoreGoldenOrder(t *testing.T) {
	cfg := config.Default().Rank

	a := Signals{
		AgeHours: 2, MaxCVSS: 9.8, KEV: true, MaxEPSS: 0.97,
		Outlets: 5, ClusterAgeHours: 6, SourceWeight: 1.0, KeywordMatch: true,
	}
	b := Signals{
		AgeHours: 120, MaxCVSS: 4.3, KEV: false, MaxEPSS: 0.02,
		Outlets: 1, ClusterAgeHours: 0, SourceWeight: 0.6, KeywordMatch: false,
	}

	sa, sb := Score(a, cfg), Score(b, cfg)
	if !(sa > sb) {
		t.Fatalf("expected A (%.4f) to rank strictly above B (%.4f)", sa, sb)
	}
	if sa < 0.95 {
		t.Errorf("A score = %.4f, want ~0.98", sa)
	}
	if sb > 0.20 {
		t.Errorf("B score = %.4f, want ~0.14", sb)
	}
}

func TestRecencyDecay(t *testing.T) {
	if got := recency(0, 48); math.Abs(got-1.0) > 1e-9 {
		t.Errorf("recency(0) = %v, want 1.0", got)
	}
	if got := recency(48, 48); math.Abs(got-0.5) > 1e-9 {
		t.Errorf("recency(one half-life) = %v, want 0.5", got)
	}
	if got := recency(-5, 48); got != 1.0 {
		t.Errorf("negative age should clamp to 1.0, got %v", got)
	}
}

func TestVelocity(t *testing.T) {
	if v := velocity(1, 0, 0.5); v != 0 {
		t.Errorf("size-1 velocity = %v, want 0", v)
	}
	if v := velocity(6, 12, 0.5); v != 1.0 {
		t.Errorf("size-6 in 12h should saturate, got %v", v)
	}
	if v := velocity(3, 0, 0.5); v != 1.0 {
		t.Errorf("burst (age<floor) should saturate, got %v", v)
	}
	if v := velocity(2, 100, 0.5); math.Abs(v-0.04) > 1e-9 {
		t.Errorf("slow cluster velocity = %v, want 0.04", v)
	}
}

func TestRankOrdersByScore(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	hot := store.DigestCluster{
		ClusterID: 1, Size: 4, FirstSeen: now.Unix() - 3600, LastSeen: now.Unix() - 60,
		Articles: []store.DigestArticle{{SourceName: "a", SourceWeight: 1.0, PublishedAt: now.Unix() - 60}},
		CVEs:     []store.DigestCVE{{ID: "CVE-2026-1", CVSSScore: f(9.9), EPSS: f(0.95), IsKEV: true}},
	}
	cold := store.DigestCluster{
		ClusterID: 2, Size: 1, FirstSeen: now.Unix() - 500*3600, LastSeen: now.Unix() - 500*3600,
		Articles: []store.DigestArticle{{SourceName: "b", SourceWeight: 0.5, PublishedAt: now.Unix() - 500*3600}},
	}

	scored := Rank([]store.DigestCluster{cold, hot}, config.Default().Rank, nil, now)
	if scored[0].Cluster.ClusterID != 1 {
		t.Errorf("hot KEV cluster should rank first, got cluster %d", scored[0].Cluster.ClusterID)
	}
	if !(scored[0].Score > scored[1].Score) {
		t.Errorf("scores not descending: %.4f then %.4f", scored[0].Score, scored[1].Score)
	}
}

func TestVelocityCountsOutletsNotArticles(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	story := func(id int64, spanHours int64, outlets ...string) store.DigestCluster {
		c := store.DigestCluster{ClusterID: id, Size: len(outlets), FirstSeen: now.Unix() - spanHours*3600, LastSeen: now.Unix()}
		for _, outlet := range outlets {
			c.Articles = append(c.Articles, store.DigestArticle{SourceName: outlet, SourceWeight: 0.9})
		}
		return c
	}
	single, followUp, wide := story(1, 0, "a"), story(2, 2, "a", "a"), story(3, 24, "a", "b", "c")
	scores := map[int64]float64{}
	for _, s := range Rank([]store.DigestCluster{single, followUp, wide}, config.Default().Rank, nil, now) {
		scores[s.Cluster.ClusterID] = s.Score
	}
	if scores[2] != scores[1] {
		t.Errorf("a follow-up by the same outlet changed the score from %.3f to %.3f", scores[1], scores[2])
	}
	if scores[3] <= scores[2] {
		t.Errorf("three outlets score %.3f, one outlet posting twice %.3f", scores[3], scores[2])
	}
}

func TestKeywordMatch(t *testing.T) {
	c := store.DigestCluster{
		Articles: []store.DigestArticle{{Title: "Fortinet FortiOS flaw exploited"}},
		CVEs:     []store.DigestCVE{{ID: "CVE-2026-1"}},
	}
	if !matchesWatchlist(c, []string{"fortinet"}) {
		t.Error("case-insensitive watchlist term should match title")
	}
	if !matchesWatchlist(c, []string{"CVE-2026-1"}) {
		t.Error("watchlist should match against CVE ids")
	}
	if matchesWatchlist(c, []string{"cisco"}) {
		t.Error("non-matching term should not match")
	}
	if matchesWatchlist(c, nil) {
		t.Error("empty watchlist should not match")
	}
}

func TestWatchlistTermStartsAWord(t *testing.T) {
	for _, tc := range []struct {
		term, title string
		want        bool
	}{
		{"sap", "WhatsApp rolls out passkeys", false},
		{"sap", "SAP NetWeaver zero-day under attack", true},
		{"sap", "WhatsApp and SAP ship fixes", true},
		{" sap ", "Attackers target SAP", true},
		{"ios", "BIOS flaw affects millions of laptops", false},
		{"cisco ios", "Cisco IOS XE bug exploited", true},
		{"forti", "FortiOS flaw exploited", true},
		{"ios 20", "Apple ships iOS 20.1", true},
		{"ios 2", "Apple ships iOS 20.1", false},
		{".net", "Critical bug in ASP.NET Core", true},
		{".net", "Netgear routers hijacked", false},
		{"c++", "Memory bug in a C++ library", true},
		{"c++", "Cisco patches a critical flaw", false},
		{"fortinet", "米Fortinet製品に脆弱性", true},
		{"脆弱性", "重大な脆弱性を修正", true},
		{" ", "Attackers target SAP", false},
	} {
		c := store.DigestCluster{Articles: []store.DigestArticle{{Title: tc.title}}}
		if got := matchesWatchlist(c, []string{tc.term}); got != tc.want {
			t.Errorf("watchlist %q on %q = %v, want %v", tc.term, tc.title, got, tc.want)
		}
	}
	for id, want := range map[string]bool{"CVE-2026-1234": true, "CVE-2026-12345": false} {
		c := store.DigestCluster{CVEs: []store.DigestCVE{{ID: id}}}
		if got := matchesWatchlist(c, []string{"cve-2026-1234"}); got != want {
			t.Errorf("watchlist cve-2026-1234 on a story about %s = %v, want %v", id, got, want)
		}
	}
}

func TestWatchlistTermDoesNotSpanTwoHeadlines(t *testing.T) {
	c := store.DigestCluster{Articles: []store.DigestArticle{{Title: "Bug hits crypto exchange"}, {Title: "Server vendor breached"}}}
	if matchesWatchlist(c, []string{"exchange server"}) {
		t.Error("the end of one headline and the start of the next were read as one text")
	}
}
