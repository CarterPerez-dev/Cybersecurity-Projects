/*
©AngelaMos | 2026
reporter.go

Reporter interface and factory that dispatches to format-specific
implementations

NewReporter selects a TerminalReporter, JSONReporter, SARIFReporter, or
JUnitReporter based on the output format. Without an output file, output
goes to stdout. fileReporter wraps any of them and opens the file only
when there is a report to write, because opening it empties it, and a
scan that fails before that must not cost the previous report.

A report that could not be written completely is an error, or a full disk
would look like a finished scan.

Every format has to show the whole Content, which includes the targets that
could not be scanned and what the filters left out: a report without
findings reads as an all-clear.

Color codes only help somebody who looks at a terminal. In a file or a pipe
they are garbage between the words, so usesColor looks at where the report
goes. NO_COLOR and TERM=dumb are how a user or a terminal says no.

Key exports:
  Reporter - interface with Report(content) error
  NewReporter - factory returning the correct implementation

Connects to:
  scanner.go - calls NewReporter with the scan options
  config/config.go - output format and file, quiet mode, and tool version
  content.go - Content, which every Reporter gets
  terminal.go, json.go, sarif.go, junit.go - implement Reporter
*/

package report

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/config"
)

type Reporter interface {
	Report(content Content) error
}

func NewReporter(cfg *config.Config) (Reporter, error) {
	newReporter, err := selectFormat(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.OutputFile == "" {
		return newReporter(os.Stdout), nil
	}
	return &fileReporter{
		path:        cfg.OutputFile,
		newReporter: newReporter,
	}, nil
}

func selectFormat(cfg *config.Config) (func(w io.Writer) Reporter, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Output)) {
	case "terminal", "":
		return func(w io.Writer) Reporter {
			return &TerminalReporter{
				w:       bufio.NewWriter(w),
				colored: usesColor(w),
				quiet:   cfg.Quiet,
			}
		}, nil
	case "json":
		return func(w io.Writer) Reporter {
			return &JSONReporter{w: w}
		}, nil
	case "sarif":
		return func(w io.Writer) Reporter {
			return &SARIFReporter{w: w, version: cfg.Version}
		}, nil
	case "junit":
		return func(w io.Writer) Reporter {
			return &JUnitReporter{w: w}
		}, nil
	default:
		return nil, fmt.Errorf("unsupported output format: %s", cfg.Output)
	}
}

func usesColor(w io.Writer) bool {
	file, isFile := w.(*os.File)
	if !isFile || os.Getenv("NO_COLOR") != "" ||
		os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

type fileReporter struct {
	path        string
	newReporter func(w io.Writer) Reporter
}

func (r *fileReporter) Report(content Content) error {
	file, err := os.Create(r.path)
	if err != nil {
		return fmt.Errorf("creating output file: %w", err)
	}
	return errors.Join(r.newReporter(file).Report(content), file.Close())
}
