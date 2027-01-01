/*
©AngelaMos | 2026
json_test.go

Tests: the JSON document that scripts read

Tests:
  TestJSON_Finding - the fields of a finding, but not its timestamp, target
ID, and column, and of its CIS control only the ID, title, and level
  TestJSON_NothingFound - an empty list, never null
  TestJSON_Failures - what was not scanned is in the document

Connects to:
  json.go - under test
  reporter_test.go - the shared finding
*/

package report

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func writeJSON(
	t *testing.T,
	findings finding.Collection,
	failures ...error,
) (string, jsonReport) {
	t.Helper()

	var out strings.Builder
	require.NoError(t, (&JSONReporter{w: &out}).Report(findings, failures))

	var report jsonReport
	require.NoError(t, json.Unmarshal([]byte(out.String()), &report))
	return out.String(), report
}

func TestJSON_Finding(t *testing.T) {
	full := privilegedWeb().
		WithCategory("Docker Compose").
		WithDescription("a < b & c").
		WithRemediation("Remove it.").
		WithReferences("https://docs.docker.com/").
		WithLocation(&finding.Location{Path: "compose.yml", Line: 4}).
		WithCISControl(&finding.CISControl{
			ID: "5.5", Title: "No privileged containers", Level: 1,
		})
	bare := finding.New("X", "x", finding.SeverityLow, finding.Target{})

	out, report := writeJSON(t, finding.Collection{full, bare})

	assert.Equal(t, 2, report.Summary.Total)
	assert.Equal(
		t,
		map[string]int{"CRITICAL": 1, "LOW": 1},
		report.Summary.BySeverity,
	)
	require.Len(t, report.Findings, 2)

	written := report.Findings[0]
	written.Timestamp = ""
	assert.Equal(t, jsonFinding{
		ID:          full.ID,
		RuleID:      "CIS-5.5",
		Title:       "Service 'web' runs in privileged mode",
		Description: "a < b & c",
		Severity:    "CRITICAL",
		Category:    "Docker Compose",
		Target:      jsonTarget{Type: "compose", Name: "compose.yml"},
		Location:    &jsonLocation{Path: "compose.yml", Line: 4},
		Remediation: "Remove it.",
		References:  []string{"https://docs.docker.com/"},
		CISControl: &jsonCIS{
			ID: "5.5", Title: "No privileged containers", Level: 1,
		},
	}, written)

	assert.Contains(t, out, `"a < b & c"`)
	assert.Nil(t, report.Findings[1].Location)
	assert.Nil(t, report.Findings[1].CISControl)
}

func TestJSON_NothingFound(t *testing.T) {
	out, report := writeJSON(t, nil)
	assert.Zero(t, report.Summary.Total)
	assert.Contains(t, out, `"findings": []`)
	assert.NotContains(t, out, "null")
	assert.NotContains(t, out, `"errors"`)
}

func TestJSON_Failures(t *testing.T) {
	_, report := writeJSON(t, nil, errors.New("image: inspecting web"))
	assert.Equal(t, []string{"image: inspecting web"}, report.Errors)
}
