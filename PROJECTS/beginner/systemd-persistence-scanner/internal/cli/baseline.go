/*
©AngelaMos | 2026
baseline.go

Baseline subcommand for save and diff operations

The save subcommand runs a full scan and saves findings as a JSON
baseline snapshot. The diff subcommand runs a fresh scan and shows
only findings that are new since the baseline was taken. With --json
both print the same object as the scan subcommand: what was saved, or
what is new.
*/

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/sentinel/internal/baseline"
	"github.com/CarterPerez-dev/sentinel/internal/config"
	"github.com/CarterPerez-dev/sentinel/internal/report"
	"github.com/CarterPerez-dev/sentinel/internal/scanner"
	"github.com/CarterPerez-dev/sentinel/internal/ui"
	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

var flagBaselinePath string

func init() {
	baselineCmd.PersistentFlags().StringVar(
		&flagBaselinePath, "file", "sentinel-baseline.json",
		"path to baseline snapshot file",
	)
	baselineCmd.AddCommand(baselineSaveCmd)
	baselineCmd.AddCommand(baselineDiffCmd)
	rootCmd.AddCommand(baselineCmd)
}

var baselineCmd = &cobra.Command{
	Use:   "baseline",
	Short: "Manage baseline snapshots",
}

var baselineSaveCmd = &cobra.Command{
	Use:   "save",
	Short: "Save current state as baseline",
	Args:  cobra.NoArgs,
	RunE:  runBaselineSave,
}

var baselineDiffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Show changes since baseline",
	Args:  cobra.NoArgs,
	RunE:  runBaselineDiff,
}

func runBaselineSave(_ *cobra.Command, _ []string) error {
	root, err := scanner.OpenRoot(flagRoot)
	if err != nil {
		return err
	}

	result := runScanners(root, "Scanning for baseline...")
	if err := baseline.Save(
		flagBaselinePath, result.Findings, result.Hostname,
	); err != nil {
		return err
	}

	if flagJSON {
		return report.PrintJSON(result)
	}

	fmt.Printf(
		"  %s Baseline saved to %s (%d findings)\n\n",
		ui.GreenBold(ui.Check),
		ui.Cyan(flagBaselinePath),
		len(result.Findings),
	)
	report.PrintSkipped(result)
	return nil
}

func runBaselineDiff(_ *cobra.Command, _ []string) error {
	root, err := scanner.OpenRoot(flagRoot)
	if err != nil {
		return err
	}

	snap, err := baseline.Load(flagBaselinePath)
	if err != nil {
		return fmt.Errorf(
			"load baseline %s: %w",
			flagBaselinePath, err,
		)
	}

	ignoreList, err := config.LoadIgnoreFile(flagIgnoreFile)
	if err != nil {
		return err
	}

	result := runScanners(
		root, "Scanning and comparing to baseline...",
	)
	newFindings := baseline.Diff(snap, result.Findings)
	result.Findings = filterBySeverity(
		ignoreList.Filter(newFindings), flagMinSeverity,
	)
	result.Summary = types.Tally(result.Findings)

	if flagJSON {
		return report.PrintJSON(result)
	}

	fmt.Printf(
		"  %s Baseline: %d known %s New: %d findings\n\n",
		ui.CyanBold(ui.Diamond),
		len(snap.Findings),
		ui.Dim("|"),
		len(result.Findings),
	)

	report.PrintTerminal(result)
	return nil
}
