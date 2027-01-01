/*
©AngelaMos | 2026
root.go

Root cobra command, global flags, and config initialization

Defines the portia root command and all persistent flags (--config, --format,
--verbose, --no-color, --exclude, --max-size, --hibp). Registers scan, git,
init, config, and pyproject subcommands. Execute() is the entry point called by
main.

initConfig() loads the TOML config and gives each flag that is not on the
command line the value from there. It is the PreRunE of scan, git, and config
show. The other commands do without a config, because they have to work next to
one that does not load: "portia init" writes the file that takes precedence
over a pyproject.toml with a mistake in it.

A flag on the command line wins whatever its value is. unlessSet() asks cobra
whether the flag was given, because "--depth 0" and "--hibp=false" look like
unset variables. A setting that cannot be used is an error, because a scan
without it would look like a scan with it. Not every one is caught: an exclude
pattern that matches nothing, such as a glob with a slash, is ignored without a
word, and so are --branch, --since, and --depth next to --staged.

Key exports:
  Execute - called by main to run the CLI

Connects to:
  cli/scan.go - registers scanCmd, shares cfg and global flags
  cli/git.go - registers gitCmd, shares cfg and global flags
  cli/init.go - registers initCmd and pyprojectCmd
  cli/config.go - registers configCmd
  config/config.go - calls Load() to populate cfg
  ui/banner.go - calls PrintBannerWithArt and PrintBanner for help display
*/

package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/portia/internal/config"
	"github.com/CarterPerez-dev/portia/internal/ui"
)

var (
	cfgFile    string
	format     string
	verbose    bool
	noColor    bool
	excludes   []string
	maxSize    int64
	enableHIBP bool
)

var rootCmd = &cobra.Command{
	Use:   "portia",
	Short: "Secrets scanner for codebases and git repositories",
	Long: `Portia scans codebases and git history for leaked secrets,
API keys, passwords, tokens, and private keys.`,
	SilenceUsage:     true,
	SilenceErrors:    true,
	PersistentPreRun: func(*cobra.Command, []string) { applyNoColor() },
}

func Execute() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s %s\n",
			ui.Cross, ui.Red(err.Error()))
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := signal.NotifyContext(
		context.Background(), os.Interrupt, syscall.SIGTERM,
	)
	defer cancel()

	return rootCmd.ExecuteContext(ctx)
}

func init() {
	rootCmd.PersistentFlags().StringVar(
		&cfgFile, "config", "",
		"config file (default .portia.toml)",
	)
	rootCmd.PersistentFlags().StringVarP(
		&format, "format", "f", "",
		"output format: terminal, json, sarif",
	)
	rootCmd.PersistentFlags().BoolVarP(
		&verbose, "verbose", "v", false,
		"verbose output",
	)
	rootCmd.PersistentFlags().BoolVar(
		&noColor, "no-color", false,
		"disable colored output",
	)
	rootCmd.PersistentFlags().StringSliceVarP(
		&excludes, "exclude", "e", nil,
		"paths to exclude (repeatable)",
	)
	rootCmd.PersistentFlags().Int64Var(
		&maxSize, "max-size", 0,
		"max file size in bytes (default 1MB)",
	)
	rootCmd.PersistentFlags().BoolVar(
		&enableHIBP, "hibp", false,
		"enable HIBP breach verification",
	)

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(gitCmd)
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(configCmd)
	rootCmd.AddCommand(pyprojectCmd)

	defaultHelp := rootCmd.HelpFunc()
	rootCmd.SetHelpFunc(
		func(cmd *cobra.Command, args []string) {
			if cmd.Root() == cmd {
				ui.PrintBannerWithArt(cmd.OutOrStdout())
			} else {
				ui.PrintBanner(cmd.OutOrStdout())
			}
			defaultHelp(cmd, args)
		},
	)
}

var cfg *config.Config

func applyNoColor() {
	color.NoColor = color.NoColor || noColor
}

func initConfig(cmd *cobra.Command, _ []string) error {
	loaded, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("load config: %s", ui.Printable(err.Error()))
	}
	cfg = loaded

	unlessSet(cmd, "no-color", &noColor, cfg.Output.NoColor)
	applyNoColor()
	unlessSet(cmd, "format", &format, cfg.Output.Format)
	unlessSet(cmd, "verbose", &verbose, cfg.Output.Verbose)
	unlessSet(cmd, "hibp", &enableHIBP, cfg.HIBP.Enabled)
	unlessSet(cmd, "max-size", &maxSize, cfg.Scan.MaxFileSize)
	unlessSet(cmd, "exclude", &excludes, cfg.Scan.Excludes)

	if maxSize < 0 {
		return fmt.Errorf("max file size: %d is negative", maxSize)
	}
	return nil
}

func unlessSet[T any](
	cmd *cobra.Command, flag string, value *T, configured T,
) {
	if !cmd.Flag(flag).Changed {
		*value = configured
	}
}
