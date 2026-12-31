/*
©AngelaMos | 2026
json.go

JSON reporter that emits a structured scan result document

Builds a top-level document with schema version, timestamp, severity
summary, and a finding list. CISControl, Location, and References are
included when present. So is an errors list naming the targets that could
not be scanned, and a left_out list with what the finding list lacks. Each
entry says which option or limit it was, and either how many findings of each
severity or how many containers it kept out. The summary counts every finding
the filters let through, listed or not. Output is indented JSON written via
json.Encoder with HTML escaping disabled.

Key exports:
  JSONReporter - implements Reporter for JSON output

Connects to:
  reporter.go - implements Reporter interface, returned by NewReporter
  content.go - the listed findings, and what is left out
  finding.go - converts Finding and Collection to JSON structures
*/

package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const jsonVersion = "1.1.0"

type JSONReporter struct {
	w io.Writer
}

type jsonReport struct {
	Version   string         `json:"version"`
	Timestamp string         `json:"timestamp"`
	Summary   jsonSummary    `json:"summary"`
	Findings  []jsonFinding  `json:"findings"`
	LeftOut   []jsonOmission `json:"left_out,omitempty"`
	Errors    []string       `json:"errors,omitempty"`
}

type jsonSummary struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
}

type jsonOmission struct {
	By         string       `json:"by"`
	Findings   *jsonSummary `json:"findings,omitempty"`
	Containers *int         `json:"containers,omitempty"`
}

type jsonFinding struct {
	ID          string        `json:"id"`
	RuleID      string        `json:"rule_id"`
	Title       string        `json:"title"`
	Description string        `json:"description,omitempty"`
	Severity    string        `json:"severity"`
	Category    string        `json:"category,omitempty"`
	Target      jsonTarget    `json:"target"`
	Location    *jsonLocation `json:"location,omitempty"`
	Remediation string        `json:"remediation,omitempty"`
	References  []string      `json:"references,omitempty"`
	CISControl  *jsonCIS      `json:"cis_control,omitempty"`
	Timestamp   string        `json:"timestamp"`
}

type jsonTarget struct {
	Type string `json:"type"`
	Name string `json:"name"`
	ID   string `json:"id,omitempty"`
}

type jsonLocation struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

type jsonCIS struct {
	ID          string `json:"id"`
	Section     string `json:"section,omitempty"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Scored      bool   `json:"scored"`
	Level       int    `json:"level"`
}

func (r *JSONReporter) Report(content Content) error {
	enc := json.NewEncoder(r.w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)

	return enc.Encode(r.buildReport(content))
}

func (r *JSONReporter) buildReport(content Content) jsonReport {
	listed, leftOut := content.list()
	report := jsonReport{
		Version:   jsonVersion,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Summary:   r.summarize(content.Findings),
		Findings:  make([]jsonFinding, 0, len(listed)),
	}

	for _, f := range listed {
		report.Findings = append(report.Findings, r.convertFinding(f))
	}
	for _, omission := range leftOut {
		entry := jsonOmission{
			By:         omission.By,
			Containers: omission.Containers,
		}
		if omission.Containers == nil {
			findings := r.summarize(omission.Findings)
			entry.Findings = &findings
		}
		report.LeftOut = append(report.LeftOut, entry)
	}
	for _, failure := range content.Failures {
		report.Errors = append(report.Errors, failure.Error())
	}

	return report
}

func (r *JSONReporter) summarize(findings finding.Collection) jsonSummary {
	bySeverity := make(map[string]int)
	for sev, count := range findings.CountBySeverity() {
		bySeverity[sev.String()] = count
	}
	return jsonSummary{Total: len(findings), BySeverity: bySeverity}
}

func (r *JSONReporter) convertFinding(f *finding.Finding) jsonFinding {
	jf := jsonFinding{
		ID:          f.ID,
		RuleID:      f.RuleID,
		Title:       f.Title,
		Description: f.Description,
		Severity:    f.Severity.String(),
		Category:    f.Category,
		Target: jsonTarget{
			Type: string(f.Target.Type),
			Name: f.Target.Name,
			ID:   f.Target.ID,
		},
		Remediation: f.Remediation,
		References:  f.References,
		Timestamp:   f.Timestamp.UTC().Format(time.RFC3339),
	}

	if f.Location != nil {
		jf.Location = &jsonLocation{
			Path: f.Location.Path,
			Line: f.Location.Line,
		}
	}

	if f.CISControl != nil {
		jf.CISControl = &jsonCIS{
			ID:          f.CISControl.ID,
			Section:     f.CISControl.Section,
			Title:       f.CISControl.Title,
			Description: f.CISControl.Description,
			Scored:      f.CISControl.Scored,
			Level:       f.CISControl.Level,
		}
	}

	return jf
}
