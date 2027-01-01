/*
©AngelaMos | 2026
scan.go

"scan" subcommand and shared scan execution logic

Implements "portia scan [path]" for directory scanning and provides
executeScan() which both scan and git commands use. Picks the reporter, spins
up the pipeline, optionally checks findings against HIBP (only of the rules that
report passwords), and writes the report to stdout. Everything else, such as the
banner and progress, goes to stderr, so that a redirected JSON or SARIF report
stays parseable.

A warning goes both ways. warn prints it and adds it to the result, because
whoever opens a saved report never saw what was on stderr, and a report without
findings looks the same if half of the files could not be read.

A scan that reads no file gets a warning, since the path or an exclude pattern
can be wrong. A scan for changes only says so on stderr. Its report is complete:
a commit may do nothing but delete a file, and nobody has to commit anything
after the date in --since.

A lookup can fail because of the connection, or because of what the password
looks like. One of them would hide the other, so every reason gets a warning of
its own. A secret that is Inexact is looked up as it was read. A match counts,
and no match is a failure, because the real one can be another text.

An interrupt cancels the context, which stops the scan and the lookups. Nothing
looks at the context while the report is written, so executeScan gives the
signals their default effect back first. Otherwise Ctrl-C could not end a
report that waits for whoever reads it.

Key exports:
  executeScan - shared scan driver called by runScan and runGit
  checkHIBP - annotates the findings of the lookedUp rules with breach data,
    counts failed lookups apart, and returns how many failed for each reason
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
  source/source.go - asks a Source for what it has NotScanned()
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

const noFiles = "no files were scanned"

var lookedUp = []string{
	"generic-password", "generic-secret", "command-password", "url-password",
}

var errInexact = errors.New(
	"HIBP does not list the secret as it was read, but its file may not be " +
		"text in a single encoding, so the real one can be different",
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

	return executeScan(cmd.Context(), reg, src)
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
		if onlyChanges := stagedOnly || gitSince != ""; onlyChanges {
			printWarning(noFiles)
		} else {
			warn(result, noFiles)
		}
	}
	for _, missed := range src.NotScanned() {
		warn(result, "not scanned: "+missed)
	}

	if enableHIBP && len(result.Findings) > 0 {
		failures := checkHIBP(ctx, result)
		for _, reason := range slices.Sorted(maps.Keys(failures)) {
			warn(result, fmt.Sprintf(
				"%d HIBP lookup(s) failed: %s", failures[reason], reason,
			))
		}
	}

	signal.Reset()
	return rep.Report(os.Stdout, result)
}

func warn(result *types.ScanResult, warning string) {
	result.Warnings = append(result.Warnings, warning)
	printWarning(warning)
}

func printWarning(warning string) {
	fmt.Fprintf(os.Stderr, "%s %s\n", ui.Warning, ui.Printable(warning))
}

func checkHIBP(
	ctx context.Context, result *types.ScanResult,
) map[string]int {
	client := hibp.NewClient()
	spin := ui.NewSpinner("Checking HIBP breach database...")
	spin.Start()
	defer spin.Stop()

	failures := make(map[string]int)
	for i := range result.Findings {
		f := &result.Findings[i]
		if f.Secret == "" {
			continue
		}

		if !slices.Contains(lookedUp, f.RuleID) {
			f.HIBPStatus = types.HIBPSkipped
			continue
		}

		res, err := lookUp(ctx, client, f)
		if err != nil {
			f.HIBPStatus = types.HIBPError
			result.HIBPFailed++
			failures[err.Error()]++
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
	return failures
}

func lookUp(
	ctx context.Context, client *hibp.Client, f *types.Finding,
) (hibp.Result, error) {
	var unclear error
	if f.Inexact {
		unclear = errInexact
	}
	for _, text := range append([]string{f.Secret}, f.OrSecrets...) {
		res, err := client.Check(ctx, text)
		switch {
		case errors.Is(err, hibp.ErrUnclear):
			unclear = err
		case err != nil || res.Breached:
			return res, err
		}
	}
	return hibp.Result{}, unclear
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
