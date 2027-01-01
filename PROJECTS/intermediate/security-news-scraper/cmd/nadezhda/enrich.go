// ©AngelaMos | 2026
// enrich.go

package main

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/enrich"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const headerUserAgent = "User-Agent"

var enrichCmd = &cobra.Command{
	Use:   "enrich",
	Short: "Refresh CVE intelligence (CVE List, CISA KEV, EPSS) for extracted CVEs",
	Long: "Refresh CVE intelligence for extracted CVEs from the CVE Program, CISA KEV, and EPSS. None of them needs a key. " +
		"Every run applies the current KEV catalog to all stored CVEs. CVE records and EPSS scores are fetched again once they are older than enrich.cache_ttl_hours. " +
		"scrape already runs this automatically, so this command is for manually refreshing.",
	RunE: runEnrich,
}

func init() {
	rootCmd.AddCommand(enrichCmd)
}

func runEnrich(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	stats, err := enrich.Run(cmd.Context(), st, buildEnrichClients(cfg), time.Now(), cfg.Enrich.CacheTTLHours, cfg.Enrich.NegativeTTLHours)
	if err != nil {
		return err
	}

	fmt.Fprintln(cmd.OutOrStdout(), enriched(stats))
	printFailedLookups(cmd.OutOrStdout(), "  ", stats)
	return nil
}

func enriched(stats enrich.Stats) string {
	return fmt.Sprintf("enriched %d/%d CVEs (%d KEV, %d not found)",
		stats.Enriched(), stats.Records.Due, stats.KEVHits, stats.NotFound)
}

func printFailedLookups(out io.Writer, prefix string, stats enrich.Stats) {
	for _, source := range []struct {
		progress      enrich.Progress
		item, request string
	}{
		{stats.Records, "CVE record", "lookup"},
		{stats.EPSS, "EPSS score", "request"},
	} {
		waiting, failures := source.progress.Waiting(), source.progress.Failures
		if failures == 0 {
			continue
		}
		fmt.Fprintf(out, "%s%d %s for the next run, %d %s failed, last: %v\n", prefix,
			waiting, plural(waiting, source.item+" waits", source.item+"s wait"),
			failures, plural(failures, source.request, source.request+"s"), source.progress.LastError)
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type identified struct {
	userAgent string
}

func (i identified) RoundTrip(req *http.Request) (*http.Response, error) {
	named := req.Clone(req.Context())
	named.Header.Set(headerUserAgent, i.userAgent)
	return http.DefaultTransport.RoundTrip(named)
}

func buildEnrichClients(cfg config.Config) enrich.Clients {
	httpClient := &http.Client{
		Timeout:   time.Duration(cfg.Fetch.TimeoutSeconds) * time.Second,
		Transport: identified{userAgent: cfg.Fetch.UserAgent},
	}
	return enrich.Clients{
		Core: cve.NewCVEListClient(httpClient, cve.CVEListEndpoint),
		KEV:  cve.NewKEVClient(httpClient, cve.KEVEndpoint),
		EPSS: cve.NewEPSSClient(httpClient, cve.EPSSEndpoint),
	}
}
