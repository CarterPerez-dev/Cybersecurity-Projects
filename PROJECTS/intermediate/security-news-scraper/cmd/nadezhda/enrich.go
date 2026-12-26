// ©AngelaMos | 2026
// enrich.go

package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/enrich"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const nvdAPIKeyEnv = "NVD_API_KEY"

var enrichCmd = &cobra.Command{
	Use:   "enrich",
	Short: "Refresh CVE intelligence (CVE List / NVD, CISA KEV, EPSS) for extracted CVEs",
	Long: "Refresh CVE intelligence for extracted CVEs. Keyless by default (CVE Program, CISA KEV, EPSS); uses NVD only when an NVD API key is set. " +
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

	printEnriched(cmd.OutOrStdout(), stats)
	printEnrichErrors(cmd.OutOrStdout(), "  ", stats)
	return nil
}

func printEnriched(out io.Writer, stats enrich.Stats) {
	fmt.Fprintf(out, "enriched %d/%d CVEs (%d KEV, %d not found)\n",
		stats.Enriched, stats.Total, stats.KEVHits, stats.NotFound)
}

func printEnrichErrors(out io.Writer, prefix string, stats enrich.Stats) {
	if stats.Errors > 0 {
		fmt.Fprintf(out, "%senrichment errors: %d, first: %v\n", prefix, stats.Errors, stats.FirstError)
	}
}

func buildEnrichClients(cfg config.Config) enrich.Clients {
	httpClient := &http.Client{Timeout: time.Duration(cfg.Fetch.TimeoutSeconds) * time.Second}
	return enrich.Clients{
		Core: buildCoreSource(httpClient, nvdAPIKey(cfg)),
		KEV:  cve.NewKEVClient(httpClient, cve.KEVEndpoint),
		EPSS: cve.NewEPSSClient(httpClient, cve.EPSSEndpoint),
	}
}

func buildCoreSource(httpClient *http.Client, apiKey string) cve.CVESource {
	if apiKey != "" {
		return cve.NewNVDClient(httpClient, cve.NVDEndpoint, apiKey)
	}
	return cve.NewCVEListClient(httpClient, cve.CVEListEndpoint)
}

func nvdAPIKey(cfg config.Config) string {
	if k := os.Getenv(nvdAPIKeyEnv); k != "" {
		return k
	}
	return cfg.Enrich.NVDAPIKey
}
