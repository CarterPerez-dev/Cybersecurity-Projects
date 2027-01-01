/*
©AngelaMos | 2026
cve.go

The cve command: one CVE with its scores and the stored articles that name it

It reads the store and asks no service, so it only knows CVEs that a scraped
article names. The record, the KEV status, and the EPSS score come from separate
lookups, which is why KEV and EPSS can be shown while the record is missing.

Connects to:
  root.go - loadConfig has the path of the database
  store.go - GetCVE and ArticlesForCVE read the CVE and its articles
*/

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const naValue = "n/a"

var cveCmd = &cobra.Command{
	Use:   "cve CVE-YYYY-NNNN",
	Short: "Show an enriched CVE and the articles mentioning it",
	Args:  cobra.ExactArgs(1),
	RunE:  runCVE,
}

func init() {
	rootCmd.AddCommand(cveCmd)
}

func runCVE(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	id := strings.ToUpper(args[0])
	c, err := st.GetCVE(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%s not found; run 'nadezhda scrape' to discover it", id)
		}
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s\n", c.ID)
	hasRecord := c.EnrichedAt > 0
	if hasRecord {
		fmt.Fprintf(out, "  CVSS: %s\n", cvssLine(c))
		fmt.Fprintf(out, "  CWE:  %s\n", orNA(c.CWE))
	} else {
		fmt.Fprintln(out, "  no CVE record yet; run 'nadezhda enrich'")
	}
	if hasRecord || c.IsKEV {
		fmt.Fprintf(out, "  KEV:  %s\n", kevLine(c))
	}
	if hasRecord || c.EPSS != nil {
		fmt.Fprintf(out, "  EPSS: %s\n", epssLine(c))
	}
	if c.Description != "" {
		fmt.Fprintf(out, "\n  %s\n", c.Description)
	}

	articles, err := st.ArticlesForCVE(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nMentioned in %d article(s):\n", len(articles))
	for _, a := range articles {
		fmt.Fprintf(out, "  [%s] %s\n    %s\n", a.SourceName, a.Title, a.CanonicalURL)
	}
	return nil
}

func cvssLine(c store.CVE) string {
	if c.CVSSScore == nil {
		return naValue
	}
	return fmt.Sprintf("%.1f %s (%s)  %s", *c.CVSSScore, orNA(c.CVSSSeverity), orNA(c.CVSSVersion), c.CVSSVector)
}

func kevLine(c store.CVE) string {
	if !c.IsKEV {
		return "no"
	}
	ransom := "no"
	if c.KEVRansomware {
		ransom = "yes"
	}
	return fmt.Sprintf("yes (added %s, ransomware: %s)", orNA(c.KEVDateAdded), ransom)
}

func epssLine(c store.CVE) string {
	if c.EPSS == nil || c.EPSSPercentile == nil {
		return naValue
	}
	return fmt.Sprintf("%.5f (percentile %.5f)", *c.EPSS, *c.EPSSPercentile)
}

func orNA(s string) string {
	if s == "" {
		return naValue
	}
	return s
}
