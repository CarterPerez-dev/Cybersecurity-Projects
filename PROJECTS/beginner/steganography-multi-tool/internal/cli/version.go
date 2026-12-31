/*
©AngelaMos | 2026
version.go

The version command: print the crypha build version

The number is a constant in config.go. No git tag and no build flag sets it, so
a release has to change it there and in cli_test.go. Behind it stands the Go
version that built the program.

Connects to:
  root.go - adds the command
  report.go - Version() prints both
*/

package cli

import (
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/spf13/cobra"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   cmdVersion,
		Short: "Print the crypha version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return report.Version(cmd.OutOrStdout(), jsonEnabled(cmd))
		},
	}
}
