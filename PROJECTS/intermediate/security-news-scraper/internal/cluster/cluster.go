/*
©AngelaMos | 2026
cluster.go

Groups the articles that tell the same story

Two articles that are close in time belong together if they share more than half
of the CVEs that each of them names, or if two outlets give them matching
headlines. Links add up: what matches one article of a cluster joins it, so one
wrong link merges two whole stories. Compute looks at every pair, so ten times
the articles take about a hundred times as long.

Key exports:
  Compute - Turns articles into clusters, the oldest first
  Item, Cluster - An article, and a group of them

Connects to:
  headline.go - sameStory compares two headlines
  rebuild.go - calls Compute with the articles of the store
*/

package cluster

import (
	"context"
	"sort"
	"strconv"
)

type Item struct {
	ID       int64
	SourceID int64
	Title    string
	CVEs     []string
	Time     int64
}

type Cluster struct {
	Key         string
	Members     []int64
	SourceCount int
	FirstSeen   int64
	LastSeen    int64
}

type tokenized struct {
	item  Item
	title headline
	cves  map[string]struct{}
}

func Compute(ctx context.Context, items []Item, titleThreshold int, windowSeconds int64) ([]Cluster, error) {
	n := len(items)
	prepared := make([]tokenized, n)
	for i, it := range items {
		prepared[i] = tokenized{
			item:  it,
			title: readHeadline(it.Title),
			cves:  stringSet(it.CVEs),
		}
	}

	uf := newUnionFind(n)
	for i := 0; i < n && ctx.Err() == nil; i++ {
		for j := i + 1; j < n; j++ {
			if abs64(prepared[i].item.Time-prepared[j].item.Time) > windowSeconds || uf.find(i) == uf.find(j) {
				continue
			}
			sameCVEs := shareMost(prepared[i].cves, prepared[j].cves)
			crossSource := prepared[i].item.SourceID != prepared[j].item.SourceID
			titleMatch := crossSource &&
				prepared[i].title.sameStory(prepared[j].title, titleThreshold)
			if sameCVEs || titleMatch {
				uf.union(i, j)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	groups := make(map[int][]int)
	for i := 0; i < n; i++ {
		root := uf.find(i)
		groups[root] = append(groups[root], i)
	}

	clusters := make([]Cluster, 0, len(groups))
	for _, members := range groups {
		clusters = append(clusters, buildCluster(prepared, members))
	}
	sort.Slice(clusters, func(a, b int) bool {
		if clusters[a].FirstSeen != clusters[b].FirstSeen {
			return clusters[a].FirstSeen < clusters[b].FirstSeen
		}
		return clusters[a].Members[0] < clusters[b].Members[0]
	})
	return clusters, nil
}

func buildCluster(prepared []tokenized, members []int) Cluster {
	earliest := prepared[members[0]].item
	ids := make([]int64, 0, len(members))
	sources := make(map[int64]struct{}, len(members))
	first := earliest.Time
	last := earliest.Time
	for _, m := range members {
		it := prepared[m].item
		ids = append(ids, it.ID)
		sources[it.SourceID] = struct{}{}
		if it.Time < first {
			first = it.Time
		}
		if it.Time > last {
			last = it.Time
		}
		if it.Time < earliest.Time || (it.Time == earliest.Time && it.ID < earliest.ID) {
			earliest = it
		}
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	return Cluster{
		Key:         strconv.FormatInt(earliest.ID, 10),
		Members:     ids,
		SourceCount: len(sources),
		FirstSeen:   first,
		LastSeen:    last,
	}
}

func stringSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	return set
}

func shareMost(a, b map[string]struct{}) bool {
	return 2*countShared(a, b) > max(len(a), len(b))
}

func countShared(a, b map[string]struct{}) int {
	small, large := a, b
	if len(small) > len(large) {
		small, large = large, small
	}
	shared := 0
	for k := range small {
		if _, ok := large[k]; ok {
			shared++
		}
	}
	return shared
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

type unionFind struct {
	parent []int
	rank   []int
}

func newUnionFind(n int) *unionFind {
	uf := &unionFind{parent: make([]int, n), rank: make([]int, n)}
	for i := range uf.parent {
		uf.parent[i] = i
	}
	return uf
}

func (uf *unionFind) find(x int) int {
	for uf.parent[x] != x {
		uf.parent[x] = uf.parent[uf.parent[x]]
		x = uf.parent[x]
	}
	return x
}

func (uf *unionFind) union(a, b int) {
	ra, rb := uf.find(a), uf.find(b)
	if ra == rb {
		return
	}
	if uf.rank[ra] < uf.rank[rb] {
		ra, rb = rb, ra
	}
	uf.parent[rb] = ra
	if uf.rank[ra] == uf.rank[rb] {
		uf.rank[ra]++
	}
}
