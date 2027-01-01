/*
©AngelaMos | 2026
sarif.go

SARIF 2.1.0 output reporter for CI/CD tooling integration

Serializes findings to Static Analysis Results Interchange Format for
consumption by GitHub Advanced Security, VS Code SARIF viewer, and other
compatible tools. Severity maps to SARIF error/warning/note levels. Entropy
and HIBP breach data attach as result properties. A result without breach data
was not looked up, so one that was not breached says so. A location is a URI and
not a path, so a # or ? in a file name has to be escaped to stay part of it. The
warnings of a scan become notifications of its invocation, which is where SARIF
wants what a tool has to say about its own run. Implements the Reporter
interface.

Connects to:
  reporter/reporter.go - returned by New("sarif")
  pkg/types/types.go - reads ScanResult and Finding fields
*/

package reporter

import (
	"encoding/json"
	"io"
	"net/url"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const sarifWarning = "warning"

type SARIF struct{}

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func (s *SARIF) Report(
	w io.Writer, result *types.ScanResult,
) error {
	ruleMap := make(map[string]bool)
	var sarifRules []sarifRule

	for _, f := range result.Findings {
		if ruleMap[f.RuleID] {
			continue
		}
		ruleMap[f.RuleID] = true
		sarifRules = append(sarifRules, sarifRule{
			ID:               f.RuleID,
			ShortDescription: sarifMessage{Text: f.Description},
			DefaultConfig: sarifRuleConfig{
				Level: severityToSARIF(f.Severity),
			},
		})
	}

	results := make([]sarifResult, 0, len(result.Findings))
	for _, f := range result.Findings {
		r := sarifResult{
			RuleID:  f.RuleID,
			Level:   severityToSARIF(f.Severity),
			Message: sarifMessage{Text: f.Description},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: (&url.URL{Path: f.FilePath}).String(),
						},
						Region: sarifRegion{
							StartLine: f.LineNumber,
						},
					},
				},
			},
		}

		props := make(map[string]any)
		if f.CommitSHA != "" {
			props["commit"] = f.CommitSHA
		}
		if f.Entropy > 0 {
			props["entropy"] = f.Entropy
		}
		switch f.HIBPStatus {
		case types.HIBPBreached:
			props["hibp_breached"] = true
			props["breach_count"] = f.BreachCount
		case types.HIBPClean:
			props["hibp_breached"] = false
		case types.HIBPError:
			props["hibp_failed"] = true
		case types.HIBPUnchecked, types.HIBPSkipped:
		}
		if len(props) > 0 {
			r.Properties = props
		}

		results = append(results, r)
	}

	log := sarifLog{
		Version: "2.1.0",
		Schema: "https://raw.githubusercontent.com/" +
			"oasis-tcs/sarif-spec/main/sarif-2.1/" +
			"schema/sarif-schema-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "portia",
						Version: "1.0.0",
						Rules:   sarifRules,
					},
				},
				Invocations: invocations(result.Warnings),
				Results:     results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

func invocations(warnings []string) []sarifInvocation {
	if len(warnings) == 0 {
		return nil
	}
	notifications := make([]sarifNotification, len(warnings))
	for i, warning := range warnings {
		notifications[i] = sarifNotification{
			Level:   sarifWarning,
			Message: sarifMessage{Text: warning},
		}
	}
	return []sarifInvocation{{
		ExecutionSuccessful: true,
		Notifications:       notifications,
	}}
}

func severityToSARIF(sev types.Severity) string {
	switch sev {
	case types.SeverityCritical, types.SeverityHigh:
		return "error"
	case types.SeverityMedium:
		return sarifWarning
	case types.SeverityLow:
		return "note"
	default:
		return "note"
	}
}
