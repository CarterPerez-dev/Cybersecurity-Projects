/*
©AngelaMos | 2026
root.go

Root cobra command and global flag definitions

Defines the sentinel root command with persistent flags for JSON
output, minimum severity filtering, verbose mode, custom scan root, and
ignore file. Subcommands are attached in their respective init functions.
Usage text follows a wrong flag or argument, but not an error that
comes up once a command is running. The help text takes the scanner
names from the registry, so a new scanner shows up there by itself.
*/

package cli

import (
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/sentinel/internal/scanner"
	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const namesPerLine = 6

var (
	flagJSON        bool
	flagMinSeverity types.Severity
	flagVerbose     bool
	flagRoot        string
	flagIgnoreFile  string
)

var rootCmd = &cobra.Command{
	Use:   "sentinel",
	Short: "Linux persistence mechanism scanner",
	Long: `sentinel scans a Linux system for persistence mechanisms:
places that run a program again after a reboot or a login.

Scanners, as named in findings and ignore rules:
` + scannerNames(),
	PersistentPreRun: func(
		cmd *cobra.Command, args []string,
	) {
		cmd.SilenceUsage = true
		configureLogging()
	},
}

func scannerNames() string {
	var names []string
	for _, s := range scanner.All() {
		names = append(names, s.Name())
	}

	var lines []string
	for line := range slices.Chunk(names, namesPerLine) {
		lines = append(lines, "  "+strings.Join(line, ", "))
	}
	return strings.Join(lines, "\n")
}

func configureLogging() {
	level := slog.LevelWarn
	if flagVerbose {
		level = slog.LevelDebug
	}

	handler := slog.NewTextHandler(
		os.Stderr,
		&slog.HandlerOptions{Level: level},
	)
	slog.SetDefault(slog.New(handler))
}

func init() {
	rootCmd.PersistentFlags().BoolVar(
		&flagJSON, "json", false,
		"output results as JSON",
	)
	rootCmd.PersistentFlags().Var(
		&flagMinSeverity, "min-severity",
		"minimum severity to report (info|low|medium|high|critical)",
	)
	rootCmd.PersistentFlags().BoolVar(
		&flagVerbose, "verbose", false,
		"enable verbose logging",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagRoot, "root", "/",
		"filesystem root to scan (for testing or chroot)",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagIgnoreFile, "ignore-file", "",
		"path to .sentinel-ignore.yml for suppressing findings",
	)
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
