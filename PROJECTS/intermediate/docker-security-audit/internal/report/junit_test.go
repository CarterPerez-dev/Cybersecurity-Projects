/*
©AngelaMos | 2026
junit_test.go

Tests: JUnit output that CI systems can compare between runs

Tests:
  TestJUnitReporter_Failures - one distinct test case per target that was
not scanned, since CI systems identify a test by its name
  TestJUnitReporter_SuiteOrder - the same findings, the same document

Connects to:
  junit.go - under test
*/

package report

import (
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func TestJUnitReporter_Failures(t *testing.T) {
	failures := []error{
		errors.New("container: inspecting container web"),
		errors.New("container: inspecting container db"),
	}

	var out strings.Builder
	require.NoError(t, (&JUnitReporter{w: &out}).Report(nil, failures))

	var report junitTestSuites
	require.NoError(t, xml.Unmarshal([]byte(out.String()), &report))
	assert.Equal(t, 2, report.Tests)
	assert.Equal(t, 2, report.Errors)
	assert.Zero(t, report.Failures)

	require.Len(t, report.Suites, 1)
	cases := report.Suites[0].TestCases
	require.Len(t, cases, 2)
	assert.NotEqual(t, cases[0].Name, cases[1].Name)
	for i, testCase := range cases {
		require.NotNil(t, testCase.Error)
		assert.Equal(t, failures[i].Error(), testCase.Error.Message)
	}
}

func TestJUnitReporter_SuiteOrder(t *testing.T) {
	var findings finding.Collection
	for _, category := range []string{"Images", "Compose", "Daemon", "", "A"} {
		f := finding.New("X", "x", finding.SeverityLow, finding.Target{}).
			WithCategory(category)
		findings = append(findings, f)
	}

	for range 100 {
		report := (&JUnitReporter{}).buildReport(findings, nil)
		var names []string
		for _, suite := range report.Suites {
			names = append(names, suite.Name)
		}
		require.Equal(
			t,
			[]string{"A", "Compose", "Daemon", "General", "Images"},
			names,
		)
	}
}
