/*
©AngelaMos | 2026
history.go

The runs and show commands, for the runs that khaos has saved

runs names each run it cannot read on stderr, goes on, and ends with an error.
A run that was cut off while it was saved has events but no record, and is one
of those. show takes a run ID or the path of a run.json, and prints the record
only if the events still match the hash in it.

Connects to:
  root.go - adds both commands
  read.go - Read() compares the hash of the events
  write.go - Write() saves the events first, Encode() makes the JSON for show
  statedir.go - knows the folder of the saved runs
*/

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/record"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
)

const (
	unreadRunFormat = "khaos cannot read %s: %v\n"
	errUnreadRuns   = "%d saved run(s) could not be read"
)

func newRunsCmd() *cobra.Command {
	return &cobra.Command{
		Use: "runs [directory]", Short: "list saved run records",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := statedir.Default()
			if err != nil {
				return err
			}
			dir := paths.Runs()
			if len(args) == 1 {
				dir = args[0]
			}
			entries, err := os.ReadDir(dir)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			unread := 0
			for _, entry := range entries {
				saved := filepath.Join(dir, entry.Name())
				if !entry.IsDir() || !holdsARun(saved) {
					continue
				}
				path := filepath.Join(saved, record.RecordFile)
				rec, err := record.Read(path)
				if err != nil {
					unread++
					fmt.Fprintf(cmd.ErrOrStderr(), unreadRunFormat, path, err)
					continue
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s/%s\n",
					rec.RunID, rec.Started, rec.Experiment.Name,
					rec.Verdict.Epistemic, rec.Verdict.Direction)
			}
			if unread > 0 {
				return fmt.Errorf(errUnreadRuns, unread)
			}
			return nil
		},
	}
}

func holdsARun(dir string) bool {
	for _, file := range []string{record.RecordFile, record.EventsFile} {
		if _, err := os.Stat(
			filepath.Join(dir, file),
		); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}

	return false
}

func newShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <run-id-or-run.json>",
		Short: "read a saved run and verify its events",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := args[0]
			if filepath.Base(path) == path && path != record.RecordFile {
				paths, err := statedir.Default()
				if err != nil {
					return err
				}
				path = filepath.Join(paths.Run(path), record.RecordFile)
			}
			rec, err := record.Read(path)
			if err != nil {
				return err
			}
			return writeShownRecord(cmd, rec)
		},
	}
}

func writeShownRecord(cmd *cobra.Command, rec record.Record) error {
	body, err := record.Encode(rec)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(body)
	return err
}
