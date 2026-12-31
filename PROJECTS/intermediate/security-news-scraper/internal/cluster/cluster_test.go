/*
©AngelaMos | 2026
cluster_test.go

Tests for which articles Compute puts into one cluster

The threshold is the default from config.go, so a new default is tested as well.

Tests:
  The same title joins two outlets, but not two articles of one outlet
  CVEs join articles if they are more than half of what each of them names
  A bulletin with many CVEs does not tie two stories together
  Names and everyday words bring their points, and the threshold is exact
  The time window separates, and a third article can link two others
  The earliest article gives the key, and an ended context stops the run

Connects to:
  cluster.go, headline.go - the code under test
  headline_test.go, rebuild_test.go, stories_test.go - use its helpers or limits
*/

package cluster

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
)

const bigWindow = 1 << 40

var titleThreshold = config.Default().Cluster.TitleMatch

func compute(t *testing.T, items []Item, threshold int, windowSeconds int64) []Cluster {
	t.Helper()
	clusters, err := Compute(t.Context(), items, threshold, windowSeconds)
	if err != nil {
		t.Fatal(err)
	}
	return clusters
}

func sizes(clusters []Cluster) []int {
	out := make([]int, len(clusters))
	for i, c := range clusters {
		out[i] = len(c.Members)
	}
	sort.Ints(out)
	return out
}

func findCluster(clusters []Cluster, id int64) Cluster {
	for _, c := range clusters {
		for _, m := range c.Members {
			if m == id {
				return c
			}
		}
	}
	return Cluster{}
}

func TestComputeTitleSimilarityGroups(t *testing.T) {
	items := []Item{
		{ID: 1, SourceID: 1, Title: "Acme Corp data breach exposes millions", Time: 100},
		{ID: 2, SourceID: 2, Title: "Acme Corp data breach exposed millions", Time: 200},
		{ID: 3, SourceID: 3, Title: "Acme Corp data breach hits millions", Time: 300},
		{ID: 4, SourceID: 4, Title: "Linux kernel 7 released with new scheduler", Time: 400},
	}
	clusters := compute(t, items, titleThreshold, bigWindow)

	if got := sizes(clusters); len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Fatalf("cluster sizes = %v, want [1 3]", got)
	}
	c := findCluster(clusters, 1)
	if len(c.Members) != 3 {
		t.Errorf("article 1 cluster size = %d, want 3", len(c.Members))
	}
	if c.SourceCount != 3 {
		t.Errorf("SourceCount = %d, want 3 (three distinct outlets)", c.SourceCount)
	}
	if c.Key != "1" {
		t.Errorf("cluster key = %q, want 1 (earliest article)", c.Key)
	}
	if c.FirstSeen != 100 || c.LastSeen != 300 {
		t.Errorf("span = [%d,%d], want [100,300]", c.FirstSeen, c.LastSeen)
	}
}

func TestComputeSameSourceTitlesDoNotMerge(t *testing.T) {
	items := []Item{
		{ID: 1, SourceID: 1, Title: "CISA Adds One Known Exploited Vulnerability to Catalog", Time: 100},
		{ID: 2, SourceID: 1, Title: "CISA Adds One Known Exploited Vulnerability to Catalog", Time: 200},
	}
	if got := sizes(compute(t, items, titleThreshold, bigWindow)); len(got) != 2 {
		t.Errorf("same-source identical titles sizes = %v, want [1 1] (clustering is cross-outlet)", got)
	}
}

func TestComputeSharedCVEJoinsRegardlessOfSource(t *testing.T) {
	items := []Item{
		{ID: 1, SourceID: 1, Title: "Router vendor patches critical flaw", Time: 100, CVEs: []string{"CVE-2026-1111"}},
		{ID: 2, SourceID: 1, Title: "Enterprise gear gets emergency update", Time: 200, CVEs: []string{"CVE-2026-1111"}},
		{ID: 3, SourceID: 2, Title: "Totally unrelated privacy story", Time: 300, CVEs: []string{"CVE-2026-9999"}},
	}
	clusters := compute(t, items, titleThreshold, bigWindow)
	if got := sizes(clusters); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("cluster sizes = %v, want [1 2]", got)
	}
	joined := findCluster(clusters, 1)
	if len(joined.Members) != 2 {
		t.Error("shared-CVE articles should join even from the same source")
	}
	if joined.SourceCount != 1 {
		t.Errorf("SourceCount = %d, want 1 (a same-source cluster is NOT multi-source)", joined.SourceCount)
	}
}

func TestComputeJoinsItemsThatShareMostCVEs(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
		want int
	}{
		{"same single CVE", []string{"1"}, []string{"1"}, 1},
		{"same pair", []string{"1", "2"}, []string{"2", "1"}, 1},
		{"two of three", []string{"1", "2", "3"}, []string{"1", "2"}, 1},
		{"one of two", []string{"1", "2"}, []string{"1"}, 2},
		{"one of three", []string{"1", "2", "3"}, []string{"1"}, 2},
		{"none", []string{"1"}, []string{"2"}, 2},
		{"no CVEs", nil, nil, 2},
	}
	for _, tc := range cases {
		items := []Item{
			{ID: 1, SourceID: 1, Title: "Router vendor patches critical flaw", CVEs: tc.a},
			{ID: 2, SourceID: 2, Title: "Enterprise gear gets emergency update", CVEs: tc.b},
		}
		if got := len(compute(t, items, titleThreshold, bigWindow)); got != tc.want {
			t.Errorf("%s: %d clusters, want %d", tc.name, got, tc.want)
		}
	}
}

func TestComputeBulletinDoesNotBridgeStories(t *testing.T) {
	bulletin := []string{"1", "2", "3", "4"}
	clusters := compute(t, []Item{
		{ID: 1, SourceID: 1, Title: "Cisco zero-day hits edge routers", CVEs: bulletin[:1]},
		{ID: 2, SourceID: 2, Title: "Langflow servers taken over", CVEs: bulletin[1:]},
		{ID: 3, SourceID: 3, Title: "Agency adds four vulnerabilities to its catalog", CVEs: bulletin},
	}, titleThreshold, bigWindow)
	if len(clusters) != 2 {
		t.Fatalf("%d clusters, want the bulletin with the story that has most of its CVEs and the other one alone", len(clusters))
	}
	if got := findCluster(clusters, 1); len(got.Members) != 1 {
		t.Errorf("the bulletin pulled story 1 into %v", got.Members)
	}
}

func TestComputeThresholdBoundary(t *testing.T) {
	for _, tc := range []struct {
		shared string
		a, b   string
		points int
	}{
		{"a name", "Customer records stolen from Acme", "Acme opens a warehouse", 4},
		{"a name and two words", "Customer records stolen from Acme", "Records of Acme customers leaked", 6},
		{"two names", "Acme sues Initech", "Initech apologizes to Acme", 8},
		{"a famous name and three words", "Google patches Android flaw", "Flaw in Android patched by Google", 4},
		{"a name and its famous vendor", "Google adds tabs to Chrome", "Chrome slows down, says Google", 4},
	} {
		items := []Item{{ID: 1, SourceID: 1, Title: tc.a}, {ID: 2, SourceID: 2, Title: tc.b}}
		if got := sizes(compute(t, items, tc.points, bigWindow)); len(got) != 1 {
			t.Errorf("%s: sizes = %v with a threshold of %d, want [2]", tc.shared, got, tc.points)
		}
		if got := sizes(compute(t, items, tc.points+1, bigWindow)); len(got) != 2 {
			t.Errorf("%s: sizes = %v with a threshold of %d, want [1 1]", tc.shared, got, tc.points+1)
		}
	}
}

func TestComputeWindowSeparates(t *testing.T) {
	items := []Item{
		{ID: 1, SourceID: 1, Title: "identical breaking headline text", Time: 0},
		{ID: 2, SourceID: 2, Title: "identical breaking headline text", Time: 200},
	}
	if got := sizes(compute(t, items, titleThreshold, 100)); len(got) != 2 {
		t.Errorf("outside window sizes = %v, want [1 1] (time gap > window)", got)
	}
	if got := sizes(compute(t, items, titleThreshold, 300)); len(got) != 1 || got[0] != 2 {
		t.Errorf("inside window sizes = %v, want [2]", got)
	}
}

func TestComputeKeyIsEarliestByTime(t *testing.T) {
	items := []Item{
		{ID: 10, SourceID: 1, Title: "shared story about the incident", Time: 500},
		{ID: 20, SourceID: 2, Title: "shared story about the incident", Time: 100},
	}
	clusters := compute(t, items, titleThreshold, bigWindow)
	if len(clusters) != 1 {
		t.Fatalf("clusters = %d, want 1", len(clusters))
	}
	if clusters[0].Key != "20" {
		t.Errorf("key = %q, want 20 (earliest by time, not lowest id)", clusters[0].Key)
	}
	if clusters[0].FirstSeen != 100 || clusters[0].LastSeen != 500 {
		t.Errorf("span = [%d,%d], want [100,500]", clusters[0].FirstSeen, clusters[0].LastSeen)
	}
}

func TestComputeTransitiveChain(t *testing.T) {
	items := []Item{
		{ID: 1, SourceID: 1, Title: "Acme loses customer data", Time: 100},
		{ID: 2, SourceID: 2, Title: "Stolen customer data stops production at Acme", Time: 100},
		{ID: 3, SourceID: 3, Title: "Acme restarts production after two weeks", Time: 100},
	}
	clusters := compute(t, items, titleThreshold, bigWindow)
	if len(clusters) != 1 || len(clusters[0].Members) != 3 {
		t.Errorf("transitive similarity should merge all three, got %d clusters", len(clusters))
	}
}

type expiringContext struct {
	context.Context
	checksLeft int
}

func (c *expiringContext) Err() error {
	if c.checksLeft == 0 {
		return context.Canceled
	}
	c.checksLeft--
	return nil
}

func TestComputeStopsWithItsContext(t *testing.T) {
	for _, tc := range []struct{ items, checksLeft int }{{50, 10}, {0, 0}} {
		ctx := &expiringContext{t.Context(), tc.checksLeft}
		if _, err := Compute(ctx, make([]Item, tc.items), titleThreshold, bigWindow); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v for %d items and a context that ends after %d checks", err, tc.items, tc.checksLeft)
		}
	}
}

func TestComputeEmpty(t *testing.T) {
	if c := compute(t, nil, titleThreshold, bigWindow); len(c) != 0 {
		t.Errorf("empty input -> %d clusters, want 0", len(c))
	}
}
