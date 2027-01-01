/*
©AngelaMos | 2026
junit_test.go

Tests: JUnit output that CI systems can read, and compare between runs

Tests:
  TestJUnitReporter_NothingFound - one test, and it passes
  TestJUnitReporter_FailsFromLowOn - an INFO finding is a passed test
  TestJUnitReporter_Failures - one distinct test case per target that was
not scanned, since CI systems identify a test by its name
  TestJUnitReporter_SuiteOrder - the same findings, the same document

Connects to:
  junit.go - under test
  reporter_test.go - renderAs, and the comparison of a whole document
*/

package report

import (
	"encoding/xml"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func readJUnit(t *testing.T, content Content) junitTestSuites {
	t.Helper()

	var report junitTestSuites
	out := renderAs(t, "junit", content)
	require.NoError(t, xml.Unmarshal([]byte(out), &report))
	require.Len(t, report.Suites, 1)
	return report
}

func TestJUnitReporter_NothingFound(t *testing.T) {
	report := readJUnit(t, Content{})
	assert.Equal(t, 1, report.Tests)
	assert.Zero(t, report.Failures+report.Errors)

	cases := report.Suites[0].TestCases
	require.Len(t, cases, 1)
	assert.Equal(t, "All security checks passed", cases[0].Name)
	assert.Nil(t, cases[0].Failure)
}

func TestJUnitReporter_FailsFromLowOn(t *testing.T) {
	for severity, isFailure := range map[finding.Severity]bool{
		finding.SeverityInfo:     false,
		finding.SeverityLow:      true,
		finding.SeverityMedium:   true,
		finding.SeverityHigh:     true,
		finding.SeverityCritical: true,
	} {
		report := readJUnit(t, Content{
			Findings: finding.Collection{rated("x", severity)},
		})
		suite := report.Suites[0]
		testCase := suite.TestCases[0]
		assert.Equal(t, 1, report.Tests, severity)
		assert.Equal(t, isFailure, report.Failures == 1, severity)
		assert.Equal(t, isFailure, suite.Failures == 1, severity)
		assert.Equal(t, isFailure, testCase.Failure != nil, severity)
	}
}

func TestJUnitReporter_Failures(t *testing.T) {
	failures := []error{
		errors.New("container: inspecting container web"),
		errors.New("container: inspecting container db"),
	}

	report := readJUnit(t, Content{Failures: failures})
	assert.Equal(t, 2, report.Tests)
	assert.Equal(t, 2, report.Errors)
	assert.Zero(t, report.Failures)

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
		findings = append(
			findings,
			rated("x", finding.SeverityLow).WithCategory(category),
		)
	}

	for range 100 {
		report := (&JUnitReporter{}).buildReport(
			Content{Findings: findings},
		)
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
