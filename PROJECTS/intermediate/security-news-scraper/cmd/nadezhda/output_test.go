/*
©AngelaMos | 2026
output_test.go

A redirected report must fail if the destination stops accepting writes.

Connects to:
  digest.go, list.go - the commands under test
  harness_test.go - isolates the database and configuration
*/

package main

import (
	"errors"
	"io"
	"testing"

	"github.com/spf13/cobra"
)

func TestReportCommandsReturnOutputErrors(t *testing.T) {
	newLab(t, "alpha")
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	cmd := &cobra.Command{}
	cmd.SetOut(writer)
	for name, run := range map[string]func(*cobra.Command, []string) error{
		"digest": runDigest,
		"list":   runList,
	} {
		if err := run(cmd, nil); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("%s returned %v, want a closed pipe error", name, err)
		}
	}
}
