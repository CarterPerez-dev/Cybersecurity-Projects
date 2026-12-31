/*
©AngelaMos | 2026
git.go

"git" subcommand for scanning git repository history

Implements "portia git [repo-path]" which scans commit history (or only staged
changes with --staged) for leaked secrets. Accepts --branch, --since, --depth,
and --staged flags, and takes since and depth from the loaded config if they are
not on the command line. Delegates to executeScan in scan.go once the Git source
is constructed. The path may be any directory inside of the repository.

Connects to:
  cli/root.go - registered as gitCmd via rootCmd.AddCommand, calls unlessSet()
  cli/scan.go - calls executeScan() and newRegistry()
  source/git.go - constructs NewGit() source
  ui/banner.go - calls PrintBanner() at scan start
*/

package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/internal/ui"
)

var (
	gitBranch  string
	gitSince   string
	gitDepth   int
	stagedOnly bool
)

var gitCmd = &cobra.Command{
	Use:     "git [repo-path]",
	Short:   "Scan git repository history for secrets",
	Args:    cobra.MaximumNArgs(1),
	PreRunE: initConfig,
	RunE:    runGit,
}

func init() {
	gitCmd.Flags().StringVarP(
		&gitBranch, "branch", "b", "",
		"branch to scan (default: HEAD)",
	)
	gitCmd.Flags().StringVar(
		&gitSince, "since", "",
		"scan commits since date (YYYY-MM-DD)",
	)
	gitCmd.Flags().IntVarP(
		&gitDepth, "depth", "d", 0,
		"max number of commits to scan (0 = all)",
	)
	gitCmd.Flags().BoolVar(
		&stagedOnly, "staged", false,
		"scan only staged changes",
	)
}

func runGit(cmd *cobra.Command, args []string) error {
	path := "."
	if len(args) > 0 {
		path = args[0]
	}

	ui.PrintBanner(os.Stderr)

	reg, err := newRegistry()
	if err != nil {
		return err
	}

	unlessSet(cmd, "since", &gitSince, cfg.Scan.Since)
	unlessSet(cmd, "depth", &gitDepth, cfg.Scan.Depth)
	if gitDepth < 0 {
		return fmt.Errorf("depth: %d is negative", gitDepth)
	}

	src := source.NewGit(
		path, gitBranch, gitSince, gitDepth,
		stagedOnly, maxSize, excludes,
	)

	return executeScan(cmd.Context(), reg, src)
}
