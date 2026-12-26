/*
©AngelaMos | 2026
junit.go

JUnit XML reporter for CI/CD pipeline integration

Groups findings by category into test suites and maps each finding
to a test case. Findings at or above LOW severity produce failure
elements, and targets that could not be scanned produce error elements
in a suite of their own. Produces standard JUnit XML consumable by
GitHub Actions, Jenkins, CircleCI, and most other CI platforms.

Key exports:
  JUnitReporter - implements Reporter for JUnit XML output

Connects to:
  reporter.go - implements Reporter interface, returned by NewReporter
  finding.go - converts Finding and Collection to XML structures
*/

package report

import (
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

type JUnitReporter struct {
	w          io.Writer
	severities []string
}

type junitTestSuites struct {
	XMLName   xml.Name         `xml:"testsuites"`
	Name      string           `xml:"name,attr"`
	Tests     int              `xml:"tests,attr"`
	Failures  int              `xml:"failures,attr"`
	Errors    int              `xml:"errors,attr"`
	Time      float64          `xml:"time,attr"`
	Timestamp string           `xml:"timestamp,attr"`
	Suites    []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      float64         `xml:"time,attr"`
	Timestamp string          `xml:"timestamp,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Time      float64       `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Error     *junitError   `xml:"error,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Content string `xml:",chardata"`
}

type junitError struct {
	Message string `xml:"message,attr"`
}

func (r *JUnitReporter) Report(
	findings finding.Collection,
	failures []error,
) error {
	report := r.buildReport(findings, failures)

	if _, err := fmt.Fprint(r.w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(r.w)
	enc.Indent("", "  ")

	return enc.Encode(report)
}

func (r *JUnitReporter) buildReport(
	findings finding.Collection,
	failures []error,
) junitTestSuites {
	grouped := r.groupByCategory(findings)
	timestamp := time.Now().UTC().Format(time.RFC3339)

	var suites []junitTestSuite
	totalTests := len(failures)
	totalFailures := 0

	if len(failures) > 0 {
		suites = append(suites, r.buildErrorSuite(failures, timestamp))
	}

	for _, category := range slices.Sorted(maps.Keys(grouped)) {
		suite := r.buildSuite(category, grouped[category], timestamp)
		suites = append(suites, suite)
		totalTests += suite.Tests
		totalFailures += suite.Failures
	}

	if len(suites) == 0 {
		suites = append(suites, junitTestSuite{
			Name:      "Security Checks",
			Tests:     1,
			Failures:  0,
			Errors:    0,
			Skipped:   0,
			Time:      0.001,
			Timestamp: timestamp,
			TestCases: []junitTestCase{
				{
					Name: describeEmptyReport(
						"All security checks passed",
						r.severities,
					),
					ClassName: "docksec.security",
					Time:      0.001,
				},
			},
		})
		totalTests = 1
	}

	return junitTestSuites{
		Name:      "docksec Security Scan",
		Tests:     totalTests,
		Failures:  totalFailures,
		Errors:    len(failures),
		Time:      0.001,
		Timestamp: timestamp,
		Suites:    suites,
	}
}

func (r *JUnitReporter) buildErrorSuite(
	failures []error,
	timestamp string,
) junitTestSuite {
	var testCases []junitTestCase
	for _, failure := range failures {
		testCases = append(testCases, junitTestCase{
			Name:      "Not scanned: " + failure.Error(),
			ClassName: "docksec.scan",
			Time:      0.001,
			Error:     &junitError{Message: failure.Error()},
		})
	}

	return junitTestSuite{
		Name:      "Scan Errors",
		Tests:     len(testCases),
		Failures:  0,
		Errors:    len(testCases),
		Skipped:   0,
		Time:      0.001,
		Timestamp: timestamp,
		TestCases: testCases,
	}
}

func (r *JUnitReporter) buildSuite(
	category string,
	findings finding.Collection,
	timestamp string,
) junitTestSuite {
	var testCases []junitTestCase
	failures := 0

	for _, f := range findings {
		tc := r.buildTestCase(f)
		testCases = append(testCases, tc)
		if tc.Failure != nil {
			failures++
		}
	}

	return junitTestSuite{
		Name:      category,
		Tests:     len(testCases),
		Failures:  failures,
		Errors:    0,
		Skipped:   0,
		Time:      0.001,
		Timestamp: timestamp,
		TestCases: testCases,
	}
}

func (r *JUnitReporter) buildTestCase(f *finding.Finding) junitTestCase {
	className := fmt.Sprintf("docksec.%s.%s", f.Target.Type, f.RuleID)
	name := fmt.Sprintf("%s: %s", f.Target.Name, f.Title)

	tc := junitTestCase{
		Name:      name,
		ClassName: className,
		Time:      0.001,
	}

	if f.Severity >= finding.SeverityLow {
		content := r.buildFailureContent(f)
		tc.Failure = &junitFailure{
			Message: f.Title,
			Type:    f.Severity.String(),
			Content: content,
		}
	}

	return tc
}

func (r *JUnitReporter) buildFailureContent(f *finding.Finding) string {
	content := fmt.Sprintf("Severity: %s\n", f.Severity.String())
	content += fmt.Sprintf("Target: %s\n", f.Target.String())

	if f.Location != nil {
		content += fmt.Sprintf("Location: %s\n", f.Location.String())
	}

	if f.Description != "" {
		content += fmt.Sprintf("\nDescription:\n%s\n", f.Description)
	}

	if f.Remediation != "" {
		content += fmt.Sprintf("\nRemediation:\n%s\n", f.Remediation)
	}

	if f.CISControl != nil {
		content += fmt.Sprintf(
			"\nCIS Control: %s - %s\n",
			f.CISControl.ID,
			f.CISControl.Title,
		)
	}

	return content
}

func (r *JUnitReporter) groupByCategory(
	findings finding.Collection,
) map[string]finding.Collection {
	grouped := make(map[string]finding.Collection)
	for _, f := range findings {
		cat := f.Category
		if cat == "" {
			cat = "General"
		}
		grouped[cat] = append(grouped[cat], f)
	}
	return grouped
}
