/*
©AngelaMos | 2026
types.go

Shared domain types used across most packages in sentinel

Defines the core data structures that flow through the scan pipeline:
scanner results, individual findings with severity and MITRE mappings,
and the aggregated scan report. All packages but ui and main import from
here; nothing in this package imports from internal packages.

Paths are the ones the scanned system uses itself, and Root says where
that system is mounted. A baseline or an ignore rule therefore fits it
under any mount point. Set and Type let a Severity be the value of a
command line flag.
*/

package types

import (
	"errors"
	"strings"
	"time"
)

const Version = "1.0.0"

type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	return severityNames[s]
}

func (s Severity) Label() string {
	return severityLabels[s]
}

var severityNames = map[Severity]string{
	SeverityInfo:     "info",
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

var severityLabels = map[Severity]string{
	SeverityInfo:     "INFO",
	SeverityLow:      "LOW",
	SeverityMedium:   "MEDIUM",
	SeverityHigh:     "HIGH",
	SeverityCritical: "CRITICAL",
}

func (s *Severity) Set(value string) error {
	for sev, name := range severityNames {
		if strings.EqualFold(name, value) {
			*s = sev
			return nil
		}
	}
	return errors.New("expected info, low, medium, high or critical")
}

func (*Severity) Type() string {
	return "severity"
}

type Finding struct {
	Scanner  string   `json:"scanner"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Path     string   `json:"path"`
	Evidence string   `json:"evidence"`
	MITRE    string   `json:"mitre"`
}

type SkippedPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type ScanResult struct {
	Version    string        `json:"version"`
	ScanTime   time.Time     `json:"scan_time"`
	Hostname   string        `json:"hostname"`
	Root       string        `json:"root"`
	Findings   []Finding     `json:"findings"`
	Summary    SeverityCount `json:"summary"`
	Skipped    []SkippedPath `json:"skipped"`
	DurationMs int64         `json:"duration_ms"`
}

type SeverityCount struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

func Tally(findings []Finding) SeverityCount {
	var c SeverityCount
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			c.Critical++
		case SeverityHigh:
			c.High++
		case SeverityMedium:
			c.Medium++
		case SeverityLow:
			c.Low++
		case SeverityInfo:
			c.Info++
		}
	}
	return c
}
