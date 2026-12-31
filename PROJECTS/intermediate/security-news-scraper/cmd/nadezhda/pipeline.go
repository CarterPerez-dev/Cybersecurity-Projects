/*
©AngelaMos | 2026
pipeline.go

The steps of the pipeline that scrape and watch share

ingestAndCluster reads the feeds and then builds all clusters again. Both
commands call this one function, so a step that is added here reaches both of
them. The clusters cover every article that was published or first fetched in
the last cluster.lookback_hours. Looking up the CVEs is not part of it. Each
command does that afterwards.

Connects to:
  scrape.go, watch.go (cmd) - call ingestAndCluster
  ingest.go - Run reads the feeds and stores their articles
  rebuild.go - Rebuild groups the stored articles into stories
*/

package main

import (
	"context"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/cluster"
	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/ingest"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

func ingestAndCluster(ctx context.Context, fc *fetch.Client, st *store.Store, cfg config.Config, targets []source.Source, start time.Time) (ingest.Summary, cluster.Stats, error) {
	summary, err := ingest.Run(ctx, fc, st, cfg, targets, start)
	if err != nil {
		return ingest.Summary{}, cluster.Stats{}, err
	}
	sinceUnix := start.Unix() - int64(cfg.Cluster.LookbackHours)*secondsPerHour
	windowSeconds := int64(cfg.Cluster.WindowHours) * secondsPerHour
	stats, err := cluster.Rebuild(ctx, st, cfg.Cluster.TitleMatch, windowSeconds, sinceUnix)
	if err != nil {
		return summary, cluster.Stats{}, err
	}
	return summary, stats, nil
}
