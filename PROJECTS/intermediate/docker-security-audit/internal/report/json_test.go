/*
©AngelaMos | 2026
json_test.go

Tests: the parts of the JSON document that depend on the findings

Tests:
  TestJSON_BareFinding - what a finding does not have is not in it either
  TestJSON_NothingFound - an empty list, never null
  TestJSON_TotalsCountUnlistedFindings - the limit shortens the list alone,
and only if there are more

Connects to:
  json.go - under test
  reporter_test.go - renderAs, and the comparison of a whole document
*/

package report

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func TestJSON_BareFinding(t *testing.T) {
	out := renderAs(t, "json", Content{
		Findings: finding.Collection{privilegedWeb()},
	})

	var report struct {
		Findings []map[string]any `json:"findings"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	require.Len(t, report.Findings, 1)

	written := report.Findings[0]
	delete(written, "id")
	delete(written, "timestamp")
	assert.Equal(t, map[string]any{
		"rule_id":  "CIS-5.5",
		"title":    "Service 'web' runs in privileged mode",
		"severity": "CRITICAL",
		"target":   map[string]any{"type": "compose", "name": "compose.yml"},
	}, written)
}

func TestJSON_NothingFound(t *testing.T) {
	out := renderAs(t, "json", Content{})
	assert.Contains(t, out, `"total": 0`)
	assert.Contains(t, out, `"findings": []`)
	for _, absent := range []string{"null", "left_out", "errors"} {
		assert.NotContains(t, out, absent)
	}
}

func TestJSON_TotalsCountUnlistedFindings(t *testing.T) {
	const limit = config.MaxListedFindings
	common := finding.Collection{rated("common", finding.SeverityMedium)}

	for found, omissions := range map[int]int{limit: 0, limit + 2: 1} {
		var report jsonReport
		out := renderAs(t, "json", Content{
			Findings: slices.Repeat(common, found),
		})
		require.NoError(t, json.Unmarshal([]byte(out), &report))
		assert.Equal(t, jsonSummary{
			Total:      found,
			BySeverity: map[string]int{"MEDIUM": found},
		}, report.Summary)
		assert.Len(t, report.Findings, limit)
		assert.Len(t, report.LeftOut, omissions)
	}
}
