/*
©AngelaMos | 2026
json.go

JSON output reporter

Serializes scan results to indented JSON with a findings array, a summary
block, and the warnings of the scan if there are any. Secrets are masked before
output. Implements the Reporter interface.

Connects to:
  reporter/reporter.go - returned by New("json")
  reporter/mask.go - masks secrets
  pkg/types/types.go - reads ScanResult and Finding fields
*/

package reporter

import (
	"encoding/json"
	"io"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

type JSON struct{}

type jsonOutput struct {
	Findings []jsonFinding `json:"findings"`
	Summary  jsonSummary   `json:"summary"`
	Warnings []string      `json:"warnings,omitempty"`
}

type jsonFinding struct {
	RuleID      string  `json:"rule_id"`
	Description string  `json:"description"`
	Severity    string  `json:"severity"`
	Secret      string  `json:"secret"` //nolint:gosec
	Entropy     float64 `json:"entropy,omitempty"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Commit      string  `json:"commit,omitempty"`
	Author      string  `json:"author,omitempty"`
	HIBPStatus  string  `json:"hibp_status,omitempty"`
	BreachCount int     `json:"breach_count,omitempty"`
}

type jsonSummary struct {
	TotalFiles    int    `json:"total_files"`
	TotalFindings int    `json:"total_findings"`
	TotalRules    int    `json:"total_rules"`
	Duration      string `json:"duration"`
	HIBPChecked   int    `json:"hibp_checked,omitempty"`
	HIBPBreached  int    `json:"hibp_breached,omitempty"`
	HIBPFailed    int    `json:"hibp_failed,omitempty"`
}

func (j *JSON) Report(
	w io.Writer, result *types.ScanResult,
) error {
	output := jsonOutput{
		Summary: jsonSummary{
			TotalFiles:    result.TotalFiles,
			TotalFindings: len(result.Findings),
			TotalRules:    result.TotalRules,
			Duration:      result.Duration.String(),
			HIBPChecked:   result.HIBPChecked,
			HIBPBreached:  result.HIBPBreached,
			HIBPFailed:    result.HIBPFailed,
		},
		Warnings: result.Warnings,
	}

	m := newMasker(result.Findings)
	output.Findings = make([]jsonFinding, len(result.Findings))
	for i, f := range result.Findings {
		output.Findings[i] = jsonFinding{
			RuleID:      f.RuleID,
			Description: f.Description,
			Severity:    f.Severity.String(),
			Secret:      m.secret(&f),
			Entropy:     f.Entropy,
			File:        f.FilePath,
			Line:        f.LineNumber,
			Commit:      f.CommitSHA,
			Author:      f.Author,
			HIBPStatus:  f.HIBPStatus.String(),
			BreachCount: f.BreachCount,
		}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(output)
}
