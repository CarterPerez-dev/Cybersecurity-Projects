/*
©AngelaMos | 2026
watch_test.go

Tests for the rules of the watch command, one function at a time

The tests that run whole cycles are in alerts_test.go.

Tests:
  isNotable, alertDue - score, KEV, and what was sent before decide on an alert
  toNotable - the outlet with the highest weight gives the headline and the link
  queueAlerts - stories beyond the cap stay in the queue
  resolveWatchInterval - the flag wins, and too short or unreadable is an error
  validateWebhookURL - only full http and https addresses are accepted

Connects to:
  watch.go (cmd) - the code under test
  store.go, watch.go (store) - hold the stories and alerts of the queue test
*/

package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/rank"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
	"github.com/CarterPerez-dev/nadezhda/internal/watch"
)

func TestIsNotable(t *testing.T) {
	kevCluster := store.DigestCluster{CVEs: []store.DigestCVE{{ID: "CVE-2026-1", IsKEV: true}}}
	plainCluster := store.DigestCluster{}
	tests := []struct {
		name   string
		scored rank.Scored
		watch  config.Watch
		want   bool
	}{
		{"score above threshold", rank.Scored{Cluster: plainCluster, Score: 0.9}, config.Watch{NotifyMinScore: 0.5}, true},
		{"score below threshold, not kev", rank.Scored{Cluster: plainCluster, Score: 0.2}, config.Watch{NotifyMinScore: 0.5}, false},
		{"below threshold but kev with notify_on_kev", rank.Scored{Cluster: kevCluster, Score: 0.1}, config.Watch{NotifyMinScore: 0.5, NotifyOnKEV: true}, true},
		{"kev but notify_on_kev off", rank.Scored{Cluster: kevCluster, Score: 0.1}, config.Watch{NotifyMinScore: 0.5, NotifyOnKEV: false}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNotable(tt.scored, tt.watch); got != tt.want {
				t.Errorf("isNotable = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestToNotablePicksHighestAuthoritySource(t *testing.T) {
	cvss := 9.8
	sc := rank.Scored{
		Score: 0.77,
		Cluster: store.DigestCluster{
			Articles: []store.DigestArticle{
				{Title: "low authority", CanonicalURL: "https://low", SourceName: "low", SourceWeight: 0.5},
				{Title: "high authority", CanonicalURL: "https://high", SourceName: "high", SourceWeight: 1.0},
			},
			CVEs: []store.DigestCVE{{ID: "CVE-2026-1", CVSSScore: &cvss, IsKEV: true}},
		},
	}
	n := toNotable(sc)
	if n.Title != "high authority" || n.URL != "https://high" {
		t.Errorf("representative should be the highest-source-weight article, got %q / %q", n.Title, n.URL)
	}
	if !n.IsKEV || n.MaxCVSS != 9.8 {
		t.Errorf("cve signals wrong: kev=%v cvss=%v", n.IsKEV, n.MaxCVSS)
	}
	if n.Sources != 2 {
		t.Errorf("distinct sources = %d, want 2", n.Sources)
	}
	if len(n.CVEs) != 1 || n.CVEs[0] != "CVE-2026-1" {
		t.Errorf("cves wrong: %v", n.CVEs)
	}
	if n.Score != 0.77 {
		t.Errorf("score = %v, want 0.77", n.Score)
	}
}

func TestResolveWatchInterval(t *testing.T) {
	cfg := config.Default()
	watchInterval = ""
	defer func() { watchInterval = "" }()

	if d, err := resolveWatchInterval(cfg); err != nil || d != time.Hour {
		t.Errorf("default interval = %v, %v; want 1h, nil", d, err)
	}

	watchInterval = "30m"
	if d, err := resolveWatchInterval(cfg); err != nil || d != 30*time.Minute {
		t.Errorf("flag override = %v, %v; want 30m, nil", d, err)
	}

	watchInterval = "5s"
	if _, err := resolveWatchInterval(cfg); err == nil {
		t.Error("expected an error for a sub-minimum interval")
	}

	watchInterval = "nonsense"
	if _, err := resolveWatchInterval(cfg); err == nil {
		t.Error("expected an error for a garbage interval")
	}
}

func TestValidateWebhookURL(t *testing.T) {
	good := []string{"https://hooks.slack.com/services/x", "http://127.0.0.1:39871/hook"}
	for _, u := range good {
		if err := validateWebhookURL(u); err != nil {
			t.Errorf("validateWebhookURL(%q) = %v, want nil", u, err)
		}
	}
	bad := []string{"example.com/hook", "ftp://x/y", "not a url", ""}
	for _, u := range bad {
		if err := validateWebhookURL(u); err == nil {
			t.Errorf("validateWebhookURL(%q) = nil, want error", u)
		}
	}
}

func TestAlertsBeyondTheCapStayQueued(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "watch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	src, err := st.UpsertSource(store.SourceInput{Name: "s", URL: "https://s/f", Type: "rss", Weight: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var rows []store.ClusterRow
	for i := 0; i < 5; i++ {
		id, err := st.InsertArticle(store.Article{
			SourceID: src, CanonicalURL: fmt.Sprintf("https://s/%d", i),
			ContentHash: "c" + strconv.Itoa(i), TitleHash: "t" + strconv.Itoa(i),
			Title: "story " + strconv.Itoa(i), PublishedAt: 10000, FetchedAt: 10000,
		})
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, store.ClusterRow{Key: strconv.Itoa(i), Members: []int64{id}, FirstSeen: 10000, LastSeen: 10000})
	}
	if err := st.ReplaceClusters(rows); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Watch.NotifyMinScore = 0
	items, err := buildNotable(st, cfg, 9999)
	if err != nil {
		t.Fatal(err)
	}
	report := watch.Report{Notable: items}
	if err := queueAlerts(st, &report, 2); err != nil {
		t.Fatal(err)
	}
	if len(report.Notable) != 2 || report.WaitingAlerts != 3 {
		t.Errorf("%d stories in this cycle and %d waiting, want the cap of 2 and the other 3", len(report.Notable), report.WaitingAlerts)
	}
	alerts, err := st.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 5 {
		t.Errorf("%d alerts are queued, want all 5 until they are delivered", len(alerts))
	}
}

func TestAlertDue(t *testing.T) {
	quiet := config.Watch{NotifyMinScore: 0.5, NotifyOnKEV: true}
	story := func(score float64, kev bool) rank.Scored {
		return rank.Scored{Score: score, Cluster: store.DigestCluster{
			Articles: []store.DigestArticle{{ID: 1}, {ID: 2}},
			CVEs:     []store.DigestCVE{{ID: "CVE-2026-1", IsKEV: kev}},
		}}
	}
	cases := []struct {
		name   string
		story  rank.Scored
		alerts map[int64]store.Alert
		watch  config.Watch
		want   bool
	}{
		{"new and notable", story(0.9, false), nil, quiet, true},
		{"new and quiet", story(0.1, false), nil, quiet, false},
		{"already sent", story(0.9, false), map[int64]store.Alert{2: {}}, quiet, false},
		{"refused while notable, quiet by now", story(0.1, false), map[int64]store.Alert{2: {Pending: true}}, quiet, true},
		{"sent, then listed in KEV", story(0.1, true), map[int64]store.Alert{2: {}}, quiet, true},
		{"sent as a KEV story", story(0.9, true), map[int64]store.Alert{2: {KEV: true}}, quiet, false},
		{"sent, then listed in KEV with notify_on_kev off", story(0.9, true), map[int64]store.Alert{2: {}}, config.Watch{NotifyMinScore: 0.5}, false},
	}
	for _, tc := range cases {
		if got := alertDue(tc.story, tc.alerts, tc.watch); got != tc.want {
			t.Errorf("%s: due = %v, want %v", tc.name, got, tc.want)
		}
	}
}
