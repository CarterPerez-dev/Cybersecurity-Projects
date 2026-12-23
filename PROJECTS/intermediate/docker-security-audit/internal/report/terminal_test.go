/*
©AngelaMos | 2026
terminal_test.go

Tests: the report a person reads

Service names, paths, and error messages come from the scanned files, so
they can hold anything a terminal acts on.

Tests:
  TestTerminal_ControlCharacters - no scanned text can hide or forge a line
  TestTerminal_Colors - color codes are all that a colored report adds
  TestTerminal_Order - categories by name, findings from the worst down
  TestTerminal_NothingFound - an all-clear, unless a filter hid something

Connects to:
  terminal.go - under test
  reporter_test.go - render and the shared finding
*/

package report

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var colorCode = regexp.MustCompile(`\x1b\[\d+m`)

func colored() *config.Config {
	return config.New()
}

func uncolored() *config.Config {
	cfg := config.New()
	cfg.OutputFile = "report.txt"
	return cfg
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

	for _, cfg := range []*config.Config{colored(), uncolored()} {
		newReporter, err := selectFormat(cfg)
		require.NoError(t, err)

		var out strings.Builder
		require.NoError(t, newReporter(&out).Report(
			finding.Collection{f},
			[]error{errors.New(hostile)},
		))
		text := colorCode.ReplaceAllString(out.String(), "")

		for _, character := range []string{
			"\x1b", "\a", "\r", "\u009b", "\x9b2J", "\u202e", "\u2066",
			"\u200b", "\x7f", "\nforged",
		} {
			assert.NotContains(t, text, character, "%q", character)
		}
		assert.Contains(t, text, "' runs in privileged mode")
		assert.Contains(t, text, "Not scanned: web")
	}
}

func TestTerminal_Colors(t *testing.T) {
	f := privilegedWeb().
		WithDescription("Privileged containers have full access to host " +
			"devices and bypass every security feature.").
		WithRemediation("Remove 'privileged: true'.").
		WithLocation(&finding.Location{Path: "compose.yml", Line: 4})

	for _, findings := range [][]*finding.Finding{nil, {f}} {
		var withColor, without strings.Builder
		require.NoError(t, render(t, &withColor, colored(), findings...))
		require.NoError(t, render(t, &without, uncolored(), findings...))

		assert.Contains(t, withColor.String(), "\x1b[")
		assert.Equal(
			t,
			without.String(),
			colorCode.ReplaceAllString(withColor.String(), ""),
		)
	}
}

func TestTerminal_Order(t *testing.T) {
	titled := func(
		title, category string,
		severity finding.Severity,
	) *finding.Finding {
		return finding.New("X", title, severity, finding.Target{}).
			WithCategory(category)
	}

	var out strings.Builder
	require.NoError(t, render(
		t,
		&out,
		uncolored(),
		titled("third", "Images", finding.SeverityLow),
		titled("second", "Daemon", finding.SeverityInfo),
		titled("first", "Daemon", finding.SeverityHigh),
	))

	order := regexp.MustCompile(`first|second|third|Total findings: 3`).
		FindAllString(out.String(), -1)
	assert.Equal(
		t,
		[]string{"first", "second", "third", "Total findings: 3"},
		order,
	)
}

func TestTerminal_NothingFound(t *testing.T) {
	var out strings.Builder
	require.NoError(t, render(t, &out, uncolored()))
	assert.Equal(t, "No security issues found.\n", out.String())

	filtered := uncolored()
	filtered.Severity = []string{"high", "critical"}
	out.Reset()
	require.NoError(t, render(t, &out, filtered))
	assert.Equal(
		t,
		"No findings with severity high or critical.\n",
		out.String(),
	)
}
