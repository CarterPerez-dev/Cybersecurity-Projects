/*
©AngelaMos | 2026
formats.go

The formats command: list every registered carrier and its capabilities

The names come from the registry and the descriptions from the config package.
report.go puts the two together.

Connects to:
  root.go - adds the command
  report.go - Formats() prints the table or the JSON
*/

package cli

import (
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/spf13/cobra"
)

func newFormatsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   cmdFormats,
		Short: "List the available carrier formats",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return report.Formats(cmd.OutOrStdout(), jsonEnabled(cmd))
		},
	}
}
