/*
©AngelaMos | 2026
scan.go

Scan subcommand that runs all persistence scanners

Executes every registered scanner against the target root, filters
findings by ignore rules and minimum severity, tallies results, and
renders output in terminal or JSON format. The banner and the progress
animation belong to a scan and not to the root command, whose other
subcommands print shell scripts and completions.
*/

package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/sentinel/internal/config"
	"github.com/CarterPerez-dev/sentinel/internal/report"
	"github.com/CarterPerez-dev/sentinel/internal/scanner"
	"github.com/CarterPerez-dev/sentinel/internal/ui"
	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

func init() {
	rootCmd.AddCommand(scanCmd)
}

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan for persistence mechanisms",
	Args:  cobra.NoArgs,
	RunE:  runScan,
}

func runScan(_ *cobra.Command, _ []string) error {
	root, err := scanner.OpenRoot(flagRoot)
	if err != nil {
		return err
	}

	ignoreList, err := config.LoadIgnoreFile(flagIgnoreFile)
	if err != nil {
		return err
	}

	result := runScanners(root, "Scanning persistence mechanisms...")
	result.Findings = filterBySeverity(
		ignoreList.Filter(result.Findings), flagMinSeverity,
	)
	result.Summary = types.Tally(result.Findings)

	if flagJSON {
		return report.PrintJSON(result)
	}

	fmt.Printf(
		"  %s Scanned %d modules across %s\n\n",
		ui.GreenBold(ui.Check),
		len(scanner.All()),
		flagRoot,
	)

	report.PrintTerminal(result)
	return nil
}

func runScanners(
	root *scanner.Root, message string,
) types.ScanResult {
	if !flagJSON {
		ui.PrintBanner()
		spinner := ui.NewSpinner(message)
		spinner.Start()
		defer spinner.Stop()
	}

	start := time.Now()
	findings := scanner.RunAll(root)
	duration := time.Since(start)

	return types.ScanResult{
		Version:    types.Version,
		ScanTime:   start,
		Hostname:   root.Hostname(),
		Root:       flagRoot,
		Findings:   findings,
		Summary:    types.Tally(findings),
		Skipped:    root.Skipped(),
		DurationMs: duration.Milliseconds(),
	}
}

func filterBySeverity(
	findings []types.Finding, min types.Severity,
) []types.Finding {
	if min == types.SeverityInfo {
		return findings
	}

	var filtered []types.Finding
	for _, f := range findings {
		if f.Severity >= min {
			filtered = append(filtered, f)
		}
	}
	return filtered
}
