/*
©AngelaMos | 2026
reporter.go

Reporter interface and format-dispatching factory

Defines the Reporter interface used by all output formatters and provides
New() to select the correct implementation based on a format string
("terminal", "json", "sarif"). Defaults to Terminal when the format is empty.
Any other format is an error: a program that asked for "JSON" and got the
terminal report could not read it.

Key exports:
  Reporter - interface with Report(w io.Writer, result *ScanResult) error
  New - factory returning Terminal, JSON, or SARIF reporters

Connects to:
  reporter/terminal.go - returned by New("terminal") or New("")
  reporter/json.go - returned by New("json")
  reporter/sarif.go - returned by New("sarif")
  cli/scan.go - calls New(format) before a scan and Report() after it
*/

package reporter

import (
	"fmt"
	"io"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

type Reporter interface {
	Report(w io.Writer, result *types.ScanResult) error
}

func New(format string) (Reporter, error) {
	switch format {
	case "", "terminal":
		return &Terminal{}, nil
	case "json":
		return &JSON{}, nil
	case "sarif":
		return &SARIF{}, nil
	default:
		return nil, fmt.Errorf(
			"unknown format %q, use terminal, json, or sarif", format,
		)
	}
}
