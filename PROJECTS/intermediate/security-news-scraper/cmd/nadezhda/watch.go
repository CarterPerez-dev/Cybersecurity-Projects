/*
©AngelaMos | 2026
watch.go

The watch command: the scrape pipeline on a timer, with alerts for new stories

The loop itself is in internal/watch and knows nothing about feeds or the store.
This file builds one cycle for it: read and cluster the news, look up the CVEs,
pick the stories that deserve an alert, and queue them in the store. A story is
new if it was fetched since watch first ran with a webhook, whatever its publish
time says. markSent runs after the webhook has accepted a message, so a crash in
between repeats an alert instead of losing it. Without a webhook, stories are
only counted.

Connects to:
  pipeline.go, enrich.go (cmd), scrape.go - have the first half of a cycle
  watch.go (watch) - Run and Once drive the cycle
  notify.go - WebhookNotifier posts the alerts
  watch.go (store) - keeps the start time and the state of each alert
  rank.go - scores the new stories
*/

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/enrich"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/rank"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
	"github.com/CarterPerez-dev/nadezhda/internal/watch"
)

const untitledCluster = "(untitled cluster)"

var (
	watchInterval string
	watchOnce     bool
	watchNoEnrich bool
)

var watchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Run as a daemon, re-ingesting on an interval with an optional webhook notify",
	Long: "Run nadezhda as a long-lived daemon that re-ingests every enabled source on an interval " +
		"(default from config, override with --interval). Each cycle scrapes, clusters, and enriches " +
		"exactly like the scrape command. When watch.webhook_url is set in the config file, new high-signal " +
		"stories are POSTed to that webhook (Slack, Discord, or any JSON endpoint). A story is sent once, " +
		"and once more if CISA later lists one of its CVEs as exploited. An alert the webhook does not " +
		"accept is sent again in the next cycle, until its story is older than cluster.lookback_hours.",
	RunE: runWatch,
}

func init() {
	watchCmd.Flags().StringVar(&watchInterval, "interval", "", "re-ingest interval, e.g. 30m or 1h (overrides watch.interval in config)")
	watchCmd.Flags().BoolVar(&watchOnce, "once", false, "run a single cycle and exit instead of looping")
	watchCmd.Flags().BoolVar(&watchNoEnrich, "no-enrich", false, "skip the keyless CVE enrichment pass each cycle")
	rootCmd.AddCommand(watchCmd)
}

func runWatch(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	interval, err := resolveWatchInterval(cfg)
	if err != nil {
		return err
	}
	hasWebhook := cfg.Watch.WebhookURL != ""
	if hasWebhook {
		if err := validateWebhookURL(cfg.Watch.WebhookURL); err != nil {
			return err
		}
	}

	srcs, err := source.Load(cfg.SourcesPath)
	if err != nil {
		return err
	}
	targets := source.Enabled(srcs)
	if len(targets) == 0 {
		return fmt.Errorf("watch: no enabled sources to poll")
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	fc := fetch.New(fetch.Options{
		UserAgent:    cfg.Fetch.UserAgent,
		PerHostRate:  cfg.Fetch.PerHostRate,
		PerHostBurst: cfg.Fetch.PerHostBurst,
		Timeout:      time.Duration(cfg.Fetch.TimeoutSeconds) * time.Second,
		MaxRetries:   cfg.Fetch.MaxRetries,
	})

	out := cmd.ErrOrStderr()
	if !hasWebhook {
		fmt.Fprintln(out, "watch: watch.webhook_url is not set, so notable stories are only counted here and no alert is sent")
	}
	if watchNoEnrich && cfg.Watch.NotifyOnKEV {
		fmt.Fprintln(out, "watch: --no-enrich with notify_on_kev set: KEV status is never computed, so KEV alerts will not fire")
	}

	clients := buildEnrichClients(cfg)
	cycle := func(ctx context.Context) (watch.Report, error) {
		start := time.Now()
		since := start.Unix()
		if hasWebhook {
			var err error
			if since, err = st.WatchingSince(since); err != nil {
				return watch.Report{}, err
			}
		}
		summary, cstats, err := ingestAndCluster(ctx, fc, st, cfg, targets, start)
		if err != nil {
			return watch.Report{}, err
		}
		printSourceProblems(out, "watch: ", summary)
		newArticles, duplicates, failed := summary.Totals()

		var stats enrich.Stats
		if !watchNoEnrich {
			stats = watchEnrich(ctx, out, st, clients, cfg)
		}

		notable, err := buildNotable(st, cfg, since)
		if err != nil {
			return watch.Report{}, err
		}
		report := watch.Report{
			Start:        start,
			Duration:     time.Since(start),
			NewArticles:  newArticles,
			Duplicates:   duplicates,
			SkippedItems: summary.ItemErrors(),
			Clusters:     cstats.Total,
			Enriched:     stats.Enriched(),
			KEVHits:      stats.KEVHits,
			Failed:       failed,
			Notable:      notable,
			Err:          summary.Err(),
		}
		if hasWebhook {
			err = queueAlerts(st, &report, cfg.Watch.NotifyMaxItems)
		}
		return report, err
	}

	opts := watch.Options{
		Interval:   interval,
		RunAtStart: true,
		Cycle:      cycle,
		Out:        out,
	}
	if hasWebhook {
		opts.Notifier = watch.WebhookNotifier{
			URL:       cfg.Watch.WebhookURL,
			Client:    &http.Client{Timeout: time.Duration(cfg.Fetch.TimeoutSeconds) * time.Second},
			Delivered: func(items []watch.NotableItem) error { return markSent(st, items) },
		}
	}

	if watchOnce {
		return watch.Once(cmd.Context(), opts)
	}
	return watch.Run(cmd.Context(), opts)
}

func resolveWatchInterval(cfg config.Config) (time.Duration, error) {
	raw := cfg.Watch.Interval
	if watchInterval != "" {
		raw = watchInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("watch: invalid interval %q: %w", raw, err)
	}
	if d < config.MinWatchInterval {
		return 0, fmt.Errorf("watch: interval %s is below the minimum %s", d, config.MinWatchInterval)
	}
	return d, nil
}

func validateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("watch: webhook_url is not a valid URL: %w", watch.WithoutURL(err))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("watch: webhook_url must start with http:// or https://")
	}
	if u.Host == "" {
		return fmt.Errorf("watch: webhook_url must include a host")
	}
	return nil
}

func watchEnrich(ctx context.Context, out io.Writer, st *store.Store, clients enrich.Clients, cfg config.Config) enrich.Stats {
	ectx, cancel := context.WithTimeout(ctx, enrichBudget)
	defer cancel()
	stats, err := enrich.Run(ectx, st, clients, time.Now(), cfg.Enrich.CacheTTLHours, cfg.Enrich.NegativeTTLHours)
	if ctx.Err() != nil {
		return stats
	}
	if err != nil {
		fmt.Fprintf(out, "watch: enrich degraded, KEV/CVE data may be stale: %v\n", err)
	}
	printFailedLookups(out, "watch: ", stats)
	return stats
}

func buildNotable(st *store.Store, cfg config.Config, since int64) ([]watch.NotableItem, error) {
	fresh, err := st.NewlyFetchedClusters(since)
	if err != nil {
		return nil, err
	}
	alerts, err := st.Alerts()
	if err != nil {
		return nil, err
	}
	var items []watch.NotableItem
	for _, sc := range rank.Rank(fresh, cfg.Rank, cfg.Watchlist, time.Now()) {
		if alertDue(sc, alerts, cfg.Watch) {
			items = append(items, toNotable(sc))
		}
	}
	return items, nil
}

func alertDue(sc rank.Scored, alerts map[int64]store.Alert, w config.Watch) bool {
	for _, a := range sc.Cluster.Articles {
		if alert, known := alerts[a.ID]; known {
			return alert.Pending || (w.NotifyOnKEV && !alert.KEV && listedInKEV(sc.Cluster))
		}
	}
	return isNotable(sc, w)
}

func queueAlerts(st *store.Store, r *watch.Report, limit int) error {
	alerts := make(map[int64]store.Alert)
	for _, item := range r.Notable {
		for _, id := range item.ArticleIDs {
			alerts[id] = store.Alert{Pending: true}
		}
	}
	if len(r.Notable) > limit {
		r.WaitingAlerts = len(r.Notable) - limit
		r.Notable = r.Notable[:limit]
	}
	if err := st.SaveAlerts(alerts); err != nil {
		return err
	}
	expired, err := st.DropExpiredAlerts()
	r.ExpiredAlerts = expired
	return err
}

func markSent(st *store.Store, items []watch.NotableItem) error {
	alerts := make(map[int64]store.Alert)
	for _, item := range items {
		for _, id := range item.ArticleIDs {
			alerts[id] = store.Alert{KEV: item.IsKEV}
		}
	}
	return st.SaveAlerts(alerts)
}

func isNotable(sc rank.Scored, w config.Watch) bool {
	return sc.Score >= w.NotifyMinScore || (w.NotifyOnKEV && listedInKEV(sc.Cluster))
}

func listedInKEV(c store.DigestCluster) bool {
	return slices.ContainsFunc(c.CVEs, func(v store.DigestCVE) bool { return v.IsKEV })
}

func toNotable(sc rank.Scored) watch.NotableItem {
	c := sc.Cluster
	title, link := representativeArticle(c.Articles)
	item := watch.NotableItem{
		Title:   title,
		URL:     link,
		Score:   sc.Score,
		IsKEV:   listedInKEV(c),
		Sources: c.OutletCount(),
	}
	for _, v := range c.CVEs {
		item.CVEs = append(item.CVEs, v.ID)
		if v.CVSSScore != nil {
			item.MaxCVSS = max(item.MaxCVSS, *v.CVSSScore)
		}
	}
	for _, a := range c.Articles {
		item.ArticleIDs = append(item.ArticleIDs, a.ID)
	}
	return item
}

func representativeArticle(articles []store.DigestArticle) (title, link string) {
	if len(articles) == 0 {
		return untitledCluster, ""
	}
	best := articles[0]
	for _, a := range articles[1:] {
		if a.SourceWeight > best.SourceWeight {
			best = a
		}
	}
	return best.Title, best.CanonicalURL
}
