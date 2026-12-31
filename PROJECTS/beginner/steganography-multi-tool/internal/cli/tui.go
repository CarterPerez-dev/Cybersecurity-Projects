/*
©AngelaMos | 2026
tui.go

The tui command plus the terminal check that launches the wizard on a bare invocation

launchInteractive wants both stdin and stdout to be a terminal. It is a
variable, so that a test can switch it off. The tui command starts the wizard
without this check.

Connects to:
  root.go - adds the command, and asks launchInteractive() if crypha got none
  tui.go (tui) - Run() is the wizard
  tui_test.go (cli) - replaces launchInteractive
*/

package cli

import (
	"os"

	"github.com/CarterPerez-dev/crypha/internal/tui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var launchInteractive = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func newTuiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   cmdTUI,
		Short: "Launch the interactive terminal wizard",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return tui.Run()
		},
	}
}
