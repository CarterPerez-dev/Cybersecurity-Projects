/*
©AngelaMos | 2026
junit.go

JUnit XML reporter for CI/CD pipeline integration

Groups findings by category into test suites and maps each finding
to a test case. Findings at or above LOW severity produce failure
elements, and targets that could not be scanned produce error elements
in a suite of their own. What is left out becomes a skipped test in another
one. The number of findings or containers is in its message and not in its
name, because CI systems recognize a test by its name. Produces standard
JUnit XML consumable by GitLab CI, Jenkins, CircleCI, and most other CI
platforms.

Key exports:
  JUnitReporter - implements Reporter for JUnit XML output

Connects to:
  reporter.go - implements Reporter interface, returned by NewReporter
  content.go - the listed findings, and what is left out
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
	w io.Writer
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
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Content string `xml:",chardata"`
}

type junitError struct {
	Message string `xml:"message,attr"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
}

func (r *JUnitReporter) Report(content Content) error {
	if _, err := fmt.Fprint(r.w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(r.w)
	enc.Indent("", "  ")
	if err := enc.Encode(r.buildReport(content)); err != nil {
		return err
	}

	_, err := fmt.Fprintln(r.w)
	return err
}

func (r *JUnitReporter) buildReport(content Content) junitTestSuites {
	listed, leftOut := content.list()
	grouped := r.groupByCategory(listed)
	timestamp := time.Now().UTC().Format(time.RFC3339)

	var suites []junitTestSuite
	if len(content.Failures) > 0 {
		suites = append(
			suites,
			r.buildErrorSuite(content.Failures, timestamp),
		)
	}

	for _, category := range slices.Sorted(maps.Keys(grouped)) {
		suites = append(
			suites,
			r.buildSuite(category, grouped[category], timestamp),
		)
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
					Name: content.describeEmpty(
						"All security checks passed",
					),
					ClassName: "docksec.security",
					Time:      0.001,
				},
			},
		})
	}

	if len(leftOut) > 0 {
		suites = append(suites, r.buildOmissionSuite(leftOut, timestamp))
	}

	report := junitTestSuites{
		Name:      "docksec Security Scan",
		Time:      0.001,
		Timestamp: timestamp,
		Suites:    suites,
	}
	for _, suite := range suites {
		report.Tests += suite.Tests
		report.Failures += suite.Failures
		report.Errors += suite.Errors
	}
	return report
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

func (r *JUnitReporter) buildOmissionSuite(
	leftOut []Omission,
	timestamp string,
) junitTestSuite {
	var testCases []junitTestCase
	for _, omission := range leftOut {
		testCases = append(testCases, junitTestCase{
			Name:      omission.reason(),
			ClassName: "docksec.scan",
			Time:      0.001,
			Skipped:   &junitSkipped{Message: omission.amount()},
		})
	}

	return junitTestSuite{
		Name:      "Left Out",
		Tests:     len(testCases),
		Failures:  0,
		Errors:    0,
		Skipped:   len(testCases),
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
