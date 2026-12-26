/*
©AngelaMos | 2026
scan.go

"scan" subcommand and shared scan execution logic

Implements "portia scan [path]" for directory scanning and provides
executeScan() which both scan and git commands use. Picks the reporter, spins
up the pipeline, optionally checks findings against HIBP (generic-password and
generic-secret rules only), and writes the report to stdout. Everything else,
such as the banner and progress, goes to stderr, so that a redirected JSON or
SARIF report stays parseable.

An interrupt cancels the context, which stops the scan and the lookups. Nothing
looks at the context while the report is written, so executeScan gives the
signals their default effect back first. Otherwise Ctrl-C could not end a
report that waits for whoever reads it.

Key exports:
  executeScan - shared scan driver called by runScan and runGit
  checkHIBP - annotates generic-password/secret findings with breach data,
    counts failed lookups apart, and returns the first lookup error
  newRegistry - builds the rule registry with the config's rule selection and
    allowlist, and rejects settings that could not take effect

Connects to:
  cli/root.go - registered as scanCmd, reads global flags
  cli/git.go - calls executeScan() and newRegistry()
  config/config.go - calls AllowlistConfig.Compile()
  engine/pipeline.go - creates and runs Pipeline
  hibp/client.go - creates Client and calls Check() for HIBP verification
  reporter/reporter.go - calls New(format) and Report()
  source/directory.go - constructs NewDirectory() source
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/portia/internal/engine"
	"github.com/CarterPerez-dev/portia/internal/hibp"
	"github.com/CarterPerez-dev/portia/internal/reporter"
	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/internal/ui"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

var scanCmd = &cobra.Command{
	Use:     "scan [path]",
	Short:   "Scan a directory for secrets",
	Args:    cobra.MaximumNArgs(1),
	PreRunE: initConfig,
	RunE:    runScan,
}

func runScan(cmd *cobra.Command, args []string) error {
	path := "."
	if len(args) > 0 {
		path = args[0]
	}

	ui.PrintBanner(os.Stderr)

	reg, err := newRegistry()
	if err != nil {
		return err
	}

	src := source.NewDirectory(path, maxSize, excludes)

	err = executeScan(cmd.Context(), reg, src)
	for _, unreadable := range src.Unreadable() {
		fmt.Fprintf(os.Stderr, "%s not scanned: %s\n",
			ui.Warning, ui.Printable(unreadable.Error()))
	}
	return err
}

func executeScan(
	ctx context.Context,
	reg *rules.Registry,
	src source.Source,
) error {
	rep, err := reporter.New(format)
	if err != nil {
		return err
	}

	spin := ui.NewSpinner("Scanning for secrets...")
	if !verbose {
		spin.Start()
	}

	start := time.Now()
	p := engine.NewPipeline(reg)
	p.SetVerbose(verbose)
	result, err := p.Run(ctx, src)
	spin.Stop()

	if err != nil {
		return errors.New(ui.Printable(err.Error()))
	}

	result.Duration = time.Since(start)

	if result.TotalFiles == 0 {
		fmt.Fprintf(os.Stderr, "%s no files were scanned\n", ui.Warning)
	}
	if skipped := src.TooLarge(); skipped > 0 {
		fmt.Fprintf(os.Stderr,
			"%s not scanned: %d file(s) over the size limit, "+
				"which --max-size raises\n",
			ui.Warning, skipped)
	}

	if enableHIBP && len(result.Findings) > 0 {
		if err := checkHIBP(ctx, result); err != nil {
			fmt.Fprintf(os.Stderr, "%s %d HIBP lookup(s) failed: %s\n",
				ui.Warning, result.HIBPFailed, err)
		}
	}

	signal.Reset()
	return rep.Report(os.Stdout, result)
}

func checkHIBP(ctx context.Context, result *types.ScanResult) error {
	client := hibp.NewClient()
	spin := ui.NewSpinner("Checking HIBP breach database...")
	spin.Start()
	defer spin.Stop()

	var firstErr error
	for i := range result.Findings {
		f := &result.Findings[i]
		if f.Secret == "" {
			continue
		}

		if f.RuleID != "generic-password" &&
			f.RuleID != "generic-secret" {
			f.HIBPStatus = types.HIBPSkipped
			continue
		}

		res, err := client.Check(ctx, f.Secret)
		if err != nil {
			f.HIBPStatus = types.HIBPError
			result.HIBPFailed++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		result.HIBPChecked++

		if res.Breached {
			f.HIBPStatus = types.HIBPBreached
			f.BreachCount = res.Count
			result.HIBPBreached++
		} else {
			f.HIBPStatus = types.HIBPClean
		}
	}
	return firstErr
}

func newRegistry() (*rules.Registry, error) {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)

	selected := cfg.Rules
	for _, id := range slices.Concat(selected.Enable, selected.Disable) {
		if !reg.Has(id) {
			return nil, fmt.Errorf(
				"config rules: %q is not a rule, "+
					"\"portia config rules\" lists them", id,
			)
		}
	}
	if len(selected.Enable) > 0 {
		reg.EnableOnly(selected.Enable...)
	}
	reg.Disable(selected.Disable...)

	allowlist, err := cfg.Allowlist.Compile()
	if err != nil {
		return nil, fmt.Errorf("config %s", ui.Printable(err.Error()))
	}
	reg.SetAllowlist(allowlist)

	return reg, nil
}
