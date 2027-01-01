/*
©AngelaMos | 2026
main.go

CLI entry point for docksec with scan, version, and benchmark subcommands

Builds a cobra command tree with three subcommands: scan (the primary
path), version, and benchmark (list/show CIS controls). Signal handling
via signal.NotifyContext ensures graceful shutdown on SIGINT/SIGTERM.
Scan flags map directly to config.Config fields. Only a scanner.ExitError
exits with 1, so CI can tell findings from every other error.

An empty value is an error for every flag. In a script it is usually a
variable nobody set, and --file "" next to another --file would scan less
than asked. pflag only refuses it for numbers and switches, so the text
flags string and stringSlice get a check of their own. The check hides
their type from pflag, whose help would then print the default [] of a
list, so that default is cleared.

A command that only groups others, such as benchmark, has nothing to run.
Cobra then prints its help for any word after it and calls that a success,
so newRootCmd gives these commands a function that shows the help and
accepts no arguments. A typo is an error there as well.

The justfile and the Dockerfile set version, commit, and buildDate with
-ldflags. A plain go install does not, but Go records which release it
installed.

Connects to:
  config/config.go - Config struct populated from cobra flags
  config/constants.go - ExitIncomplete for errors other than findings
  scanner/scanner.go - Scanner constructed and Run() called from runScan
  benchmark/controls.go - All() and Get() used by benchmark subcommands
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/scanner"
)

const (
	unreleased = "dev"
	textType   = "string"
	emptyList  = "[]"
)

var (
	version   = unreleased
	commit    = "none"
	buildDate = "unknown"

	errNoValue = errors.New("a value is required")
)

func main() {
	info, hasInfo := debug.ReadBuildInfo()
	if version == unreleased && hasInfo {
		version = moduleVersion(info)
	}
	os.Exit(run(os.Args[1:]))
}

func moduleVersion(info *debug.BuildInfo) string {
	if strings.HasPrefix(info.Main.Version, "v") {
		return info.Main.Version
	}
	return unreleased
}

func run(args []string) int {
	ctx, cancel := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer cancel()

	root := newRootCmd()
	root.SetArgs(args)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)

	var exitErr *scanner.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return config.ExitIncomplete
}

func newRootCmd() *cobra.Command {
	cfg := config.New()
	cfg.Version = version

	root := &cobra.Command{
		Use:   "docksec",
		Short: "Docker security audit tool",
		Long: `docksec scans Docker environments for security misconfigurations,
validates against CIS Docker Benchmark controls, and generates
actionable remediation reports.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(
		newScanCmd(cfg),
		newVersionCmd(),
		newBenchmarkCmd(),
	)
	root.InitDefaultCompletionCmd()
	for _, cmd := range root.Commands() {
		if !cmd.Runnable() {
			cmd.Args = cobra.NoArgs
			cmd.RunE = showHelp
		}
	}

	return root
}

func showHelp(cmd *cobra.Command, _ []string) error {
	return cmd.Help()
}

func newScanCmd(cfg *config.Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan Docker environment for security issues",
		Long: `Scan containers, running or not, images, the Docker daemon, Dockerfiles,
and compose files for security misconfigurations and CIS Docker Benchmark
violations.

With --file and no --target, only the files are scanned, and no Docker
daemon is needed.

Exit code 1 means a finding reached --fail-on. Exit code 2 means the
scan did not run or could not read every target.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf(
					"unexpected argument %q: use --file for each file to scan",
					args[0],
				)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), cfg)
		},
	}

	flags := cmd.Flags()

	flags.StringSliceVarP(
		&cfg.Targets,
		"target",
		"t",
		nil,
		"Scan targets: all, containers, daemon, images (default all, or none with --file)",
	)

	flags.StringSliceVarP(&cfg.Files, "file", "f", nil,
		"Dockerfile or docker-compose.yml files to scan")

	flags.StringVarP(&cfg.Output, "output", "o", "terminal",
		"Output format: terminal, json, sarif, junit")

	flags.StringVar(&cfg.OutputFile, "output-file", "",
		"Write output to file instead of stdout")

	flags.StringSliceVar(
		&cfg.Severity,
		"severity",
		nil,
		"Show only these severities: info, low, medium, high, critical (does not affect --fail-on)",
	)

	flags.StringSliceVar(&cfg.CISControls, "cis", nil,
		"Scan only for these CIS control IDs (e.g., 5.5,5.32)")

	flags.StringSliceVar(&cfg.ExcludeContainers, "exclude-container", nil,
		"Exclude containers by name pattern (e.g., 'test-*')")

	flags.StringSliceVar(&cfg.IncludeContainers, "include-container", nil,
		"Include only containers matching name pattern (e.g., 'web-*')")

	flags.StringVar(
		&cfg.FailOn,
		"fail-on",
		"",
		"Exit with code 1 if findings at or above severity: info, low, medium, high, critical",
	)

	flags.BoolVarP(&cfg.Quiet, "quiet", "q", false,
		"Minimal output (counts only, terminal format)")

	flags.BoolVarP(&cfg.Verbose, "verbose", "v", false,
		"Verbose output for debugging")

	flags.IntVar(&cfg.Workers, "workers", config.DefaultWorkerCount,
		fmt.Sprintf(
			"How many files and targets to scan at once, up to %d",
			config.MaxWorkers,
		))

	flags.VisitAll(func(flag *pflag.Flag) {
		if !strings.HasPrefix(flag.Value.Type(), textType) {
			return
		}
		flag.Value = requiredValue{flag.Value}
		if flag.DefValue == emptyList {
			flag.DefValue = ""
		}
	})

	return cmd
}

type requiredValue struct {
	pflag.Value
}

func (v requiredValue) Set(text string) error {
	if text == "" {
		return errNoValue
	}
	return v.Value.Set(text)
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("docksec %s\n", version)
			fmt.Printf("  commit:  %s\n", commit)
			fmt.Printf("  built:   %s\n", buildDate)
		},
	}
}

func newBenchmarkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "benchmark",
		Short: "CIS Docker Benchmark information",
	}

	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all available CIS controls",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				return listBenchmarkControls()
			},
		},
		&cobra.Command{
			Use:   "show [control-id]",
			Short: "Show details of a specific CIS control",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return showBenchmarkControl(args[0])
			},
		},
	)

	return cmd
}

func runScan(ctx context.Context, cfg *config.Config) (err error) {
	s, err := scanner.New(cfg)
	if err != nil {
		return fmt.Errorf("initializing scanner: %w", err)
	}
	defer func() {
		if closeErr := s.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("closing scanner: %w", closeErr)
		}
	}()

	return s.Run(ctx)
}

func listBenchmarkControls() error {
	controls := benchmark.All()
	if len(controls) == 0 {
		fmt.Println("No CIS controls registered.")
		return nil
	}

	fmt.Println("CIS Docker Benchmark Controls")
	fmt.Println("==============================")

	section := ""
	for _, c := range controls {
		if c.Section != section {
			section = c.Section
			fmt.Printf("\n[%s]\n", section)
		}
		levelStr := fmt.Sprintf("L%d", c.Level)
		scoredStr := "  "
		if c.Scored {
			scoredStr = "S "
		}
		fmt.Printf(
			"  %s %-6s %s %s\n",
			scoredStr,
			c.ID,
			levelStr,
			c.Title,
		)
	}

	fmt.Printf("\nTotal: %d controls\n", len(controls))
	fmt.Println()
	fmt.Println("Legend: S = Scored, L1/L2 = CIS Level")

	return nil
}

func showBenchmarkControl(id string) error {
	control, found := benchmark.Get(id)
	if !found {
		return fmt.Errorf("control %q not found", id)
	}

	fmt.Printf("CIS Control: %s\n", control.ID)
	fmt.Println("============" + repeatChar('=', len(control.ID)))
	fmt.Println()

	fmt.Printf("Section:     %s\n", control.Section)
	fmt.Printf("Title:       %s\n", control.Title)
	fmt.Printf("Severity:    %s\n", control.Severity.String())
	fmt.Printf("Level:       %d\n", control.Level)
	fmt.Printf("Scored:      %t\n", control.Scored)
	fmt.Println()

	fmt.Println("Description:")
	fmt.Printf("  %s\n", control.Description)
	fmt.Println()

	fmt.Println("Remediation:")
	fmt.Printf("  %s\n", control.Remediation)
	fmt.Println()

	if len(control.References) > 0 {
		fmt.Println("References:")
		for _, ref := range control.References {
			fmt.Printf("  - %s\n", ref)
		}
	}

	return nil
}

func repeatChar(c rune, n int) string {
	result := make([]rune, n)
	for i := range result {
		result[i] = c
	}
	return string(result)
}
