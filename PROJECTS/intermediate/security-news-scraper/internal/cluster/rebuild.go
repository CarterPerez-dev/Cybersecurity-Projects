/*
©AngelaMos | 2026
rebuild.go

Builds all clusters again from the articles in the store

Each run starts from nothing and replaces the clusters of the last one. If it is
interrupted, those stay. An article counts if it was published or first fetched
no earlier than sinceUnix, and one without a publish date goes by its fetch
time.

Key exports:
  Rebuild - Groups the stored articles again
  Stats - The number of clusters, of those with several outlets, and the largest

Connects to:
  pipeline.go - calls Rebuild once the feeds are read
  cluster.go - Compute does the grouping
  store.go - ClusterCandidates and ReplaceClusters read and write
*/

package cluster

import (
	"context"

	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

type Stats struct {
	Total       int
	MultiSource int
	LargestSize int
}

func Rebuild(ctx context.Context, st *store.Store, titleThreshold int, windowSeconds, sinceUnix int64) (Stats, error) {
	candidates, err := st.ClusterCandidates(sinceUnix)
	if err != nil {
		return Stats{}, err
	}
	cveMap, err := st.ArticleCVEMap()
	if err != nil {
		return Stats{}, err
	}

	items := make([]Item, len(candidates))
	for i, c := range candidates {
		items[i] = Item{ID: c.ID, SourceID: c.SourceID, Title: c.Title, Time: c.Time, CVEs: cveMap[c.ID]}
	}

	clusters, err := Compute(ctx, items, titleThreshold, windowSeconds)
	if err != nil {
		return Stats{}, err
	}

	rows := make([]store.ClusterRow, len(clusters))
	stats := Stats{Total: len(clusters)}
	for i, c := range clusters {
		rows[i] = store.ClusterRow{
			Key: c.Key, Members: c.Members, FirstSeen: c.FirstSeen, LastSeen: c.LastSeen,
		}
		if c.SourceCount > 1 {
			stats.MultiSource++
		}
		if size := len(c.Members); size > stats.LargestSize {
			stats.LargestSize = size
		}
	}

	if err := st.ReplaceClusters(rows); err != nil {
		return Stats{}, err
	}
	return stats, nil
}
