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

Report takes the targets that could not be scanned next to the findings.
Every format has to show them: a report without findings reads as an
all-clear. For the same reason, a terminal or JUnit report that a severity
filter left empty names the severities instead of saying that all is well.
JSON and SARIF do not mention the filter.

Key exports:
  Reporter - interface with Report(findings, failures) error
  NewReporter - factory returning the correct implementation

Connects to:
  scanner.go - calls NewReporter with the scan options
  config/config.go - output format and file, quiet mode, severity filter,
and tool version
  terminal.go, json.go, sarif.go, junit.go - implement Reporter
  finding.go - Report() accepts finding.Collection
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
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

type Reporter interface {
	Report(findings finding.Collection, failures []error) error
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
	switch cfg.Output {
	case "terminal", "":
		return func(w io.Writer) Reporter {
			return &TerminalReporter{
				w:          bufio.NewWriter(w),
				colored:    cfg.OutputFile == "",
				quiet:      cfg.Quiet,
				severities: cfg.Severity,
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
			return &JUnitReporter{w: w, severities: cfg.Severity}
		}, nil
	default:
		return nil, fmt.Errorf("unsupported output format: %s", cfg.Output)
	}
}

type fileReporter struct {
	path        string
	newReporter func(w io.Writer) Reporter
}

func (r *fileReporter) Report(
	findings finding.Collection,
	failures []error,
) error {
	file, err := os.Create(r.path)
	if err != nil {
		return fmt.Errorf("creating output file: %w", err)
	}
	return errors.Join(
		r.newReporter(file).Report(findings, failures),
		file.Close(),
	)
}

func describeEmptyReport(allClear string, severities []string) string {
	if len(severities) == 0 {
		return allClear
	}
	return "No findings with severity " + strings.Join(severities, " or ")
}
