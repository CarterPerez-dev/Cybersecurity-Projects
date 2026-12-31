/*
©AngelaMos | 2026
capacity.go

The capacity command: report how much a cover can hold, per carrier

A carrier that cannot use the cover is no error here, and the exit code stays 0.
Its row says why, but only if the carrier returns an error. hide also refuses a
cover that is too long for a QR code, which has a capacity of 0 here, and a
damaged image, which has the capacity that its header promises. The row for PDF
is always about attachments, because the command has no --technique flag.

Connects to:
  root.go - adds the command
  engine.go - Capacity() and CapacityAll() measure the cover
  report.go - Capacity() prints the table or the JSON
  flags.go - pathFromFlagOrArg() finds the cover
*/

package cli

import (
	"bytes"
	"os"

	"github.com/CarterPerez-dev/crypha/internal/engine"
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/spf13/cobra"
)

func newCapacityCmd() *cobra.Command {
	var format, in string

	cmd := &cobra.Command{
		Use:   cmdCapacity + " -i COVER [--format F]",
		Short: "Report how many bytes a cover can hide",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := pathFromFlagOrArg(in, args)
			if err != nil {
				return err
			}
			if path == "" {
				return errNoCover
			}
			cover, err := os.ReadFile(path)
			if err != nil {
				return err
			}

			rows, err := capacityRows(format, cover)
			if err != nil {
				return err
			}
			return report.Capacity(cmd.OutOrStdout(), rows, jsonEnabled(cmd))
		},
	}

	f := cmd.Flags()
	f.StringVar(&format, flagFormat, "", "carrier format (all applicable formats if omitted)")
	f.StringVarP(&in, flagIn, shortIn, "", "cover input path (or pass as an argument)")

	return cmd
}

func capacityRows(format string, cover []byte) ([]engine.CapacityRow, error) {
	if format == "" {
		return engine.CapacityAll(cover), nil
	}
	if _, err := engine.ResolveCarrier(format, ""); err != nil {
		return nil, err
	}
	n, cerr := engine.Capacity(format, "", bytes.NewReader(cover))
	return []engine.CapacityRow{{Format: format, Capacity: n, Err: cerr}}, nil
}
