/*
©AngelaMos | 2026
root.go

Cobra root command and CLI entry wiring for crypha

Without arguments crypha starts the wizard, or prints the help if there is no
terminal. An error can quote a name from inside a hostile file, so errorText
escapes control characters before they get to the terminal.

Key exports:
  Execute - Runs the command line, prints an error to stderr and exits with 1

Connects to:
  main.go - calls Execute()
  hide.go, reveal.go, capacity.go, formats.go, version.go, tui.go - the commands
  tui.go (tui) - Run() is the wizard
  report.go - Printable() escapes the control characters
  config.go - has the name, the version and the help text
*/

package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/CarterPerez-dev/crypha/internal/tui"
	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           config.BinaryName,
		Short:         config.ShortDescription,
		Long:          config.LongDescription,
		Version:       config.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate(config.BinaryName + " {{.Version}}\n")
	root.PersistentFlags().Bool(flagJSON, false, "emit machine-readable JSON")
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 && launchInteractive() {
			return tui.Run()
		}
		return cmd.Help()
	}
	root.AddCommand(
		newHideCmd(),
		newRevealCmd(),
		newCapacityCmd(),
		newFormatsCmd(),
		newVersionCmd(),
		newTuiCmd(),
	)
	return root
}

func Execute() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, errorText(err))
		os.Exit(1)
	}
}

func errorText(err error) string {
	text := report.Printable(err.Error())
	if !strings.HasPrefix(text, config.BinaryName) {
		text = config.BinaryName + ": " + text
	}
	return text
}
