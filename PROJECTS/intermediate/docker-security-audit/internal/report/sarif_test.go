/*
©AngelaMos | 2026
sarif_test.go

Tests: SARIF output against what GitHub code scanning accepts

GitHub refuses a file that does not match the SARIF schema or that has a
location with another URI scheme than the checkout, and it rates every
result by its rule.

Tests:
  TestSARIF_NoFindings - a successful run with empty lists, which the schema
requires
  TestSARIF_RuleDescribesItsWorstFinding - in whatever order they come
  TestSARIF_CriticalScore - above 9.0, the limit GitHub documents
  TestSARIF_Locations - escaped URIs without a scheme for every kind of
target
  TestSARIF_Fingerprints - one per finding, the same on every scan
  TestSARIF_Version - the version of the tool that ran, if it is known

Connects to:
  sarif.go - under test
  reporter_test.go - the comparison of a whole document
*/

package report

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func writeSARIF(
	t *testing.T,
	reporter SARIFReporter,
	findings ...*finding.Finding,
) (string, sarifRun) {
	t.Helper()

	var out strings.Builder
	reporter.w = &out
	require.NoError(t, reporter.Report(Content{Findings: findings}))

	var report sarifReport
	require.NoError(t, json.Unmarshal([]byte(out.String()), &report))
	require.Len(t, report.Runs, 1)
	return out.String(), report.Runs[0]
}

func mountOf(
	path string,
	severity finding.Severity,
	line int,
) *finding.Finding {
	target := finding.Target{Type: finding.TargetCompose, Name: "compose.yml"}
	title := "Service 'web' mounts sensitive path: " + path
	return finding.New("CIS-5.6", title, severity, target).
		WithDescription("About " + path).
		WithLocation(&finding.Location{Path: "compose.yml", Line: line}).
		WithCISControl(&finding.CISControl{
			ID:          "5.6",
			Title:       "Ensure sensitive directories are not mounted",
			Description: "About the control",
		})
}

func TestSARIF_NoFindings(t *testing.T) {
	out, _ := writeSARIF(t, SARIFReporter{})
	assert.Contains(t, out, `"rules": []`)
	assert.Contains(t, out, `"results": []`)
	assert.Contains(t, out, `"executionSuccessful": true`)
	assert.NotContains(t, out, "null")
}

func TestSARIF_RuleDescribesItsWorstFinding(t *testing.T) {
	logs := mountOf("/var/log", finding.SeverityMedium, 5)
	root := mountOf("/", finding.SeverityCritical, 6)
	home := mountOf("/home", finding.SeverityHigh, 7)

	for _, findings := range [][]*finding.Finding{
		{logs, root, home}, {root, home, logs}, {home, logs, root},
	} {
		_, run := writeSARIF(t, SARIFReporter{}, findings...)
		require.Len(t, run.Tool.Driver.Rules, 1)
		require.Len(t, run.Results, len(findings))

		rule := run.Tool.Driver.Rules[0]
		assert.Equal(t, "error", rule.DefaultConfig.Level)
		assert.Equal(t, "9.5", rule.Properties.SecuritySeverity)
		assert.Equal(
			t,
			"Ensure sensitive directories are not mounted",
			rule.ShortDescription.Text,
		)
		assert.Equal(t, "About the control", rule.FullDescription.Text)
	}

	_, run := writeSARIF(t, SARIFReporter{}, logs)
	rule := run.Tool.Driver.Rules[0]
	assert.Equal(t, "warning", rule.DefaultConfig.Level)
	assert.Equal(t, "5.0", rule.Properties.SecuritySeverity)
}

func TestSARIF_CriticalScore(t *testing.T) {
	_, run := writeSARIF(
		t,
		SARIFReporter{},
		mountOf("/", finding.SeverityCritical, 6),
	)
	score, err := strconv.ParseFloat(
		run.Tool.Driver.Rules[0].Properties.SecuritySeverity,
		64,
	)
	require.NoError(t, err)
	assert.Greater(t, score, 9.0)
}

func TestSARIF_Locations(t *testing.T) {
	workspace := t.TempDir()
	t.Chdir(workspace)
	workspace, err := os.Getwd()
	require.NoError(t, err)

	in := func(kind finding.TargetType, name string) *finding.Finding {
		target := finding.Target{Type: kind, Name: name, ID: "sha256:abc"}
		return finding.New("DS-TEST", "test", finding.SeverityLow, target)
	}

	for want, f := range map[string]*finding.Finding{
		"docker/container/web":            in(finding.TargetContainer, "web"),
		"docker/image/nginx:1.29":         in(finding.TargetImage, "nginx:1.29"),
		"docker/image/r.local:5000/a%20b": in(finding.TargetImage, "r.local:5000/a b"),
		"docker/daemon":                   in(finding.TargetDaemon, "docker-daemon"),
		"compose.yml":                     in(finding.TargetCompose, "compose.yml"),
		"docker/Dockerfile.prod": in(
			finding.TargetDockerfile,
			"./docker/Dockerfile.prod",
		),
		"my%20app/Dockerfile": in(
			finding.TargetDockerfile,
			filepath.Join(workspace, "my app", "Dockerfile"),
		),
		"/elsewhere/Dockerfile": in(
			finding.TargetDockerfile,
			"/elsewhere/Dockerfile",
		),
		"./web:prod.yml": in(finding.TargetCompose, "web:prod.yml"),
	} {
		_, run := writeSARIF(t, SARIFReporter{}, f)
		require.Len(t, run.Results[0].Locations, 1, want)

		uri := run.Results[0].Locations[0].PhysicalLocation.
			ArtifactLocation.URI
		assert.Equal(t, want, uri)

		parsed, err := url.Parse(uri)
		require.NoError(t, err)
		assert.Empty(t, parsed.Scheme, uri)
	}
}

func TestSARIF_Fingerprints(t *testing.T) {
	fingerprints := func() map[string]string {
		_, run := writeSARIF(
			t,
			SARIFReporter{},
			mountOf("/etc", finding.SeverityCritical, 5),
			mountOf("/root", finding.SeverityCritical, 5),
			mountOf("/root", finding.SeverityCritical, 6),
		)
		seen := make(map[string]string)
		for _, result := range run.Results {
			hash := result.PartialFingerprints["primaryLocationLineHash"]
			seen[hash] = result.Message.Text
		}
		return seen
	}

	first := fingerprints()
	assert.Len(t, first, 3)
	assert.Equal(t, first, fingerprints())
}

func TestSARIF_Version(t *testing.T) {
	out, run := writeSARIF(t, SARIFReporter{version: "1.4.2"})
	assert.Equal(t, "1.4.2", run.Tool.Driver.Version)
	assert.Contains(t, out, `"$schema": "https://json.schemastore.org/`)

	out, _ = writeSARIF(t, SARIFReporter{})
	assert.NotContains(t, out, `"version": ""`)
}
