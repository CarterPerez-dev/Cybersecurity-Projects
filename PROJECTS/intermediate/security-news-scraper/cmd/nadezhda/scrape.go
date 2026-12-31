/*
©AngelaMos | 2026
scrape.go

The scrape command: read the feeds once, cluster the stories, look up their CVEs

The lookups come last and are best effort: their errors are printed and do not
make the command fail. They have five minutes, which leaves room for the breaks
that the CVE List may ask for, up to a minute for each of three failed lookups
in a row. The command fails if it is interrupted or if every feed failed.
--source reads a single feed, also one that is switched off in the list.

Connects to:
  pipeline.go - ingestAndCluster does everything before the lookups
  enrich.go (cmd) - has the clients and prints the failed lookups
  source.go - Load and Enabled return the feeds
  fetch.go - New makes the client for the feeds
  watch.go (cmd) - uses enrichBudget and printSourceProblems as well
*/

package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/enrich"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/ingest"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const secondsPerHour = 3600

const enrichBudget = 5 * time.Minute

const (
	statusNotModified = "304"
	statusError       = "error"
	statusOK          = "ok"
	dash              = "-"
)

var (
	scrapeSource   string
	scrapeNoEnrich bool
)

var scrapeCmd = &cobra.Command{
	Use:   "scrape",
	Short: "Ingest all enabled sources once",
	RunE:  runScrape,
}

func init() {
	scrapeCmd.Flags().StringVar(&scrapeSource, "source", "", "ingest only this source by name")
	scrapeCmd.Flags().BoolVar(&scrapeNoEnrich, "no-enrich", false, "skip the keyless CVE enrichment pass")
	rootCmd.AddCommand(scrapeCmd)
}

func runScrape(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	srcs, err := source.Load(cfg.SourcesPath)
	if err != nil {
		return err
	}

	targets, err := selectTargets(srcs, scrapeSource)
	if err != nil {
		return err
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

	ctx := cmd.Context()
	now := time.Now()
	summary, cstats, err := ingestAndCluster(ctx, fc, st, cfg, targets, now)
	if err != nil {
		return err
	}
	printSummary(cmd, summary)
	fmt.Fprintf(cmd.OutOrStdout(), "%d clusters (%d multi-source, largest %d)\nstored in %s\n",
		cstats.Total, cstats.MultiSource, cstats.LargestSize, cfg.DBPath)

	if !scrapeNoEnrich {
		enrichAfterScrape(ctx, cmd, cfg, st)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return summary.Err()
}

func enrichAfterScrape(ctx context.Context, cmd *cobra.Command, cfg config.Config, st *store.Store) {
	out := cmd.OutOrStdout()
	ectx, cancel := context.WithTimeout(ctx, enrichBudget)
	defer cancel()

	stats, err := enrich.Run(ectx, st, buildEnrichClients(cfg), time.Now(), cfg.Enrich.CacheTTLHours, cfg.Enrich.NegativeTTLHours)
	recordsDue := stats.Records.Due > 0
	switch {
	case err != nil && recordsDue:
		fmt.Fprintf(out, "%s before stopping: %v\n", enriched(stats), err)
	case err != nil:
		fmt.Fprintf(out, "enrich stopped: %v (news is unaffected)\n", err)
	case recordsDue:
		fmt.Fprintln(out, enriched(stats))
	}
	printFailedLookups(out, "  ", stats)
}

func selectTargets(srcs []source.Source, only string) ([]source.Source, error) {
	if only != "" {
		for _, s := range srcs {
			if s.Name == only {
				return []source.Source{s}, nil
			}
		}
		return nil, fmt.Errorf("scrape: unknown source %q", only)
	}
	return source.Enabled(srcs), nil
}

func printSummary(cmd *cobra.Command, summary ingest.Summary) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%-18s %-8s %-8s %-5s %-5s %-5s %-5s\n", "SOURCE", "STATUS", "PARSED", "NEW", "DUP", "CVE", "ERR")
	totalCVEs := 0
	for _, r := range summary.Results {
		totalCVEs += r.CVEs
		fmt.Fprintf(out, "%-18s %-8s %-8s %-5s %-5s %-5s %-5s\n",
			r.Name, status(r), count(r, r.Parsed), count(r, r.New), count(r, r.Duplicates), count(r, r.CVEs), count(r, r.ItemErrors))
	}
	newArticles, duplicates, failed := summary.Totals()
	fmt.Fprintf(out, "\n%d new, %d duplicate, %d CVE refs across %d sources (%d failed)\n",
		newArticles, duplicates, totalCVEs, len(summary.Results), failed)
	printSourceProblems(out, "  ", summary)
}

func printSourceProblems(out io.Writer, prefix string, summary ingest.Summary) {
	for _, r := range summary.Results {
		if r.Dropped > 0 {
			fmt.Fprintf(out, "%s%s: read only the newest %d of %d items\n", prefix, r.Name, r.Parsed-r.Dropped, r.Parsed)
		}
		if r.Err != nil {
			fmt.Fprintf(out, "%s%s: %v\n", prefix, r.Name, r.Err)
		}
	}
}

func status(r ingest.SourceResult) string {
	switch {
	case r.Err != nil:
		return statusError
	case r.NotModified:
		return statusNotModified
	default:
		return statusOK
	}
}

func count(r ingest.SourceResult, n int) string {
	if r.Err != nil || r.NotModified {
		return dash
	}
	return fmt.Sprintf("%d", n)
}
