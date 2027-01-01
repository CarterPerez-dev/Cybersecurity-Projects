/*
©AngelaMos | 2026
junit.go

Turns a record into JUnit XML, so that a CI system can show a run as a test

The first test case is the control. It fails only if the verdict is a defect and
is skipped if khaos drew no conclusion. Otherwise it passes, even if the target
was down, and a note says so. A second case appears as an error if the run was
void, the fault could not be reverted or the target did not come back. The
states, such as HELD or degraded, are written out here. A new name in verdict.go
has to be copied by hand, and only some of them are covered by a test.

Connects to:
  record.go - has the record
  verdict.go - has the names of the states
  emit.go - writes the result to the path in --junit
*/

package record

import (
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	suiteName = "khaos"

	caseVerdict  = "verdict"
	caseValidity = "experiment validity"

	propRunID   = "run_id"
	propVersion = "khaos_version"
	propFault   = "fault"
	propTarget  = "target"
	propExit    = "exit_code"

	typeDefect   = "security-regression"
	typeRollback = "rollback-failed"
	typeVoid     = "experiment-void"

	messageDefect = "this control failed in the direction %s declares a defect"

	messageRollback = "khaos could not revert the fault; the target may still be degraded"

	messageVoid = "%s: nothing measured during this run can be attributed to the fault"

	messageSkipped = "%s: khaos declined to draw a conclusion from this run"

	noteDeviated = "this control held, and refusing to serve carried an availability cost khaos did not measure"

	noteCrashed = "the target stopped answering, which is an outage and not this control at work"
)

type testsuites struct {
	XMLName  xml.Name    `xml:"testsuites"`
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Time     string      `xml:"time,attr"`
	Suites   []testsuite `xml:"testsuite"`
}

type testsuite struct {
	Name      string     `xml:"name,attr"`
	Tests     int        `xml:"tests,attr"`
	Failures  int        `xml:"failures,attr"`
	Errors    int        `xml:"errors,attr"`
	Skipped   int        `xml:"skipped,attr"`
	Time      string     `xml:"time,attr"`
	Timestamp string     `xml:"timestamp,attr"`
	Props     properties `xml:"properties"`
	Cases     []testcase `xml:"testcase"`
}

type properties struct {
	Props []property `xml:"property"`
}

type property struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type testcase struct {
	Name      string   `xml:"name,attr"`
	Classname string   `xml:"classname,attr"`
	Time      string   `xml:"time,attr"`
	Failure   *detail  `xml:"failure,omitempty"`
	Error     *detail  `xml:"error,omitempty"`
	Skipped   *skipped `xml:"skipped,omitempty"`
	SystemOut string   `xml:"system-out,omitempty"`
}

type detail struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

type skipped struct {
	Message string `xml:"message,attr"`
}

func JUnit(rec Record) ([]byte, error) {
	cases := []testcase{verdictCase(rec)}

	if validity, ok := validityCase(rec); ok {
		cases = append(cases, validity)
	}

	suite := testsuite{
		Name:      rec.Experiment.Name,
		Tests:     len(cases),
		Time:      seconds(rec.DurationMS),
		Timestamp: rec.Started,
		Props:     propertiesOf(rec),
		Cases:     cases,
	}

	for _, each := range cases {
		switch {
		case each.Failure != nil:
			suite.Failures++
		case each.Error != nil:
			suite.Errors++
		case each.Skipped != nil:
			suite.Skipped++
		}
	}

	root := testsuites{
		Name:     suiteName,
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Errors:   suite.Errors,
		Skipped:  suite.Skipped,
		Time:     suite.Time,
		Suites:   []testsuite{suite},
	}

	body, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}

	return append(
		[]byte(xml.Header),
		append(body, '\n')...,
	), nil
}

func verdictCase(rec Record) testcase {
	out := testcase{
		Name:      caseVerdict,
		Classname: rec.Experiment.Name,
		Time:      seconds(rec.DurationMS),
	}

	reasons := strings.Join(rec.Verdict.Reasons, "\n")

	switch {
	case rec.Verdict.Defect:
		out.Failure = &detail{
			Message: fmt.Sprintf(messageDefect, rec.Experiment.Name),
			Type:    typeDefect,
			Body:    reasons,
		}

	case concluded(rec):
		switch rec.Verdict.Direction {
		case "HELD":
			out.SystemOut = reasons
		case "CRASHED":
			out.SystemOut = noteCrashed + "\n" + reasons
		default:
			out.SystemOut = noteDeviated + "\n" + reasons
		}

	default:
		out.Skipped = &skipped{
			Message: fmt.Sprintf(messageSkipped, rec.Verdict.Epistemic),
		}
		out.SystemOut = reasons
	}

	return out
}

func validityCase(rec Record) (testcase, bool) {
	out := testcase{
		Name:      caseValidity,
		Classname: rec.Experiment.Name,
		Time:      "0",
	}

	switch {
	case rec.Fault.RollbackFailed:
		out.Error = &detail{
			Message: messageRollback,
			Type:    typeRollback,
			Body:    strings.Join(rec.Verdict.Reasons, "\n"),
		}

	case rec.Verdict.Recovery == "degraded":
		out.Error = &detail{
			Message: "the target did not recover after rollback",
			Type:    "recovery-degraded",
			Body:    strings.Join(rec.Verdict.Reasons, "\n"),
		}

	case runInvalid(rec):
		out.Error = &detail{
			Message: fmt.Sprintf(messageVoid, rec.Verdict.Epistemic),
			Type:    typeVoid,
			Body:    strings.Join(rec.Verdict.Reasons, "\n"),
		}

	default:
		return testcase{}, false
	}

	return out, true
}

func runInvalid(rec Record) bool {
	switch rec.Verdict.Epistemic {
	case "aborted", "interrupted", "baseline-not-met", "error":
		return true
	case "probe-error":
		return !slices.Contains(rec.Verdict.Warnings, "thin-evidence")
	default:
		return false
	}
}

func concluded(rec Record) bool {
	if !rec.Verdict.Conclusive {
		return false
	}

	return rec.Verdict.Epistemic == "passed" ||
		rec.Verdict.Epistemic == "deviated"
}

func propertiesOf(rec Record) properties {
	return properties{Props: []property{
		{Name: propRunID, Value: rec.RunID},
		{Name: propVersion, Value: rec.Khaos},
		{Name: propFault, Value: rec.Fault.Kind},
		{Name: propTarget, Value: rec.Fault.Target},
		{Name: propExit, Value: strconv.Itoa(rec.Exit.Code)},
	}}
}

func seconds(ms int64) string {
	return strconv.FormatFloat(float64(ms)/1000, 'f', 3, 64)
}
