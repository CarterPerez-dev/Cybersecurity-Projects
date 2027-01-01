/*
©AngelaMos | 2026
terminal_test.go

Tests: the report a person reads

Service names, paths, and error messages come from the scanned files, so
they can hold anything a terminal acts on.

Tests:
  TestTerminal_ControlCharacters - no scanned text can hide or forge a line
  TestTerminal_Colors - color codes are all that a colored report adds
  TestTerminal_Order - categories by name, findings from the worst down, and
the others as they were found
  TestTerminal_NothingFound - an all-clear, unless a filter left something
out
  TestTerminal_QuietCountsEveryFinding - no list, so no limit either, but a
filter is named

Connects to:
  terminal.go - under test
  reporter_test.go - the shared findings, and the comparison of a whole
report
*/

package report

import (
	"bufio"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var colorCode = regexp.MustCompile(`\x1b\[\d+m`)

func printReport(
	t *testing.T,
	reporter TerminalReporter,
	content Content,
) string {
	t.Helper()

	var out strings.Builder
	reporter.w = bufio.NewWriter(&out)
	require.NoError(t, reporter.Report(content))
	return out.String()
}

func TestTerminal_ControlCharacters(t *testing.T) {
	const hostile = "web\x1b[2J\x1b[3J\x1b[H\x1b[32mNo issues.\x1b[8m" +
		"\a\r\nforged line\u009b2J\x9b2J\u202e\u2066\u200b\x7f end"

	f := finding.New(
		"CIS-5.5",
		"Service '"+hostile+"' runs in privileged mode",
		finding.SeverityCritical,
		finding.Target{
			Type: finding.TargetCompose, Name: hostile, ID: hostile,
		},
	).
		WithCategory(hostile).
		WithDescription(hostile).
		WithRemediation(hostile).
		WithLocation(&finding.Location{Path: hostile, Line: 4}).
		WithCISControl(&finding.CISControl{ID: "5.5", Title: hostile})

	for _, isColored := range []bool{true, false} {
		out := printReport(t, TerminalReporter{colored: isColored}, Content{
			Findings: finding.Collection{f},
			LeftOut:  []Omission{{By: hostile}},
			Failures: []error{errors.New(hostile)},
		})
		text := colorCode.ReplaceAllString(out, "")

		for _, character := range []string{
			"\x1b", "\a", "\r", "\u009b", "\x9b2J", "\u202e", "\u2066",
			"\u200b", "\x7f", "\nforged",
		} {
			assert.NotContains(t, text, character, "%q", character)
		}
		assert.Contains(t, text, "' runs in privileged mode")
		assert.Contains(t, text, "Left out by web")
		assert.Contains(t, text, "Not scanned: web")
	}
}

func TestTerminal_Colors(t *testing.T) {
	for _, content := range []Content{{}, mixedContent()} {
		colored := printReport(t, TerminalReporter{colored: true}, content)
		plain := printReport(t, TerminalReporter{}, content)

		assert.Contains(t, colored, "\x1b[")
		assert.Equal(t, plain, colorCode.ReplaceAllString(colored, ""))
	}
}

func TestTerminal_Order(t *testing.T) {
	const many = 30
	findings := finding.Collection{
		rated("last", finding.SeverityLow).WithCategory("Images"),
		rated("next to last", finding.SeverityInfo).WithCategory("Daemon"),
	}
	want := []string{"first"}
	for i := range many {
		title := fmt.Sprintf("number %d", i)
		want = append(want, title)
		findings = append(
			findings,
			rated(title, finding.SeverityMedium).WithCategory("Daemon"),
		)
	}
	findings = append(
		findings,
		rated("first", finding.SeverityHigh).WithCategory("Daemon"),
	)
	want = append(want, "next to last", "last", "Total findings: 33")

	out := printReport(t, TerminalReporter{}, Content{Findings: findings})
	order := regexp.MustCompile(
		`first|number \d+|next to last|last|Total findings: \d+`,
	).FindAllString(out, -1)
	assert.Equal(t, want, order)
}

func TestTerminal_NothingFound(t *testing.T) {
	const allClear = "No security issues found.\n"
	critical := finding.Collection{rated("x", finding.SeverityCritical)}

	for want, leftOut := range map[string][]Omission{
		allClear: nil,
		allClear + "Left out by --severity low: 0 findings\n": {
			{By: "--severity low"},
		},
		"No findings match the filters.\n" +
			"Left out by --severity low: 1 finding (1 CRITICAL)\n": {
			{By: "--severity low", Findings: critical},
		},
		allClear + "Left out by --exclude-container web: 0 containers\n": {
			{By: "--exclude-container web", Containers: new(0)},
		},
		"No findings match the filters.\n" +
			"Left out by --exclude-container web: 1 container\n": {
			{By: "--exclude-container web", Containers: new(1)},
		},
	} {
		content := Content{LeftOut: leftOut}
		assert.Equal(t, want, printReport(t, TerminalReporter{}, content))
	}
}

func TestTerminal_QuietCountsEveryFinding(t *testing.T) {
	const found = config.MaxListedFindings + 2
	common := finding.Collection{rated("common", finding.SeverityMedium)}

	out := printReport(t, TerminalReporter{quiet: true}, Content{
		Findings: slices.Repeat(common, found),
		LeftOut:  []Omission{{By: "--severity medium", Findings: common}},
	})
	assert.Contains(t, out, fmt.Sprintf("Total findings: %d\n", found))
	assert.Contains(t, out, fmt.Sprintf("MEDIUM:   %d\n", found))
	assert.NotContains(t, out, "common")
	assert.Equal(
		t,
		[]string{"Left out by --severity medium: 1 finding (1 MEDIUM)"},
		regexp.MustCompile("Left out.*").FindAllString(out, -1),
	)
}
