/*
©AngelaMos | 2026
terminal.go

Color-coded terminal output formatter for scan results

Renders findings in the order they come in, with color-coded labels,
file paths, evidence snippets, and MITRE technique IDs. Prints
the locations that were not read in full and a summary banner with
counts per severity level. Paths get the scan root in front, so they can
be opened on the machine that runs the scan, unless a link on the way
leads out of the root, as an absolute one does. Paths and evidence come
from the scanned system, so characters that could move the cursor or
erase the screen are written as visible escapes.
*/

package report

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/CarterPerez-dev/sentinel/internal/ui"
	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

var severityColor = map[types.Severity]func(
	a ...any,
) string{
	types.SeverityCritical: ui.HiRedBold,
	types.SeverityHigh:     ui.RedBold,
	types.SeverityMedium:   ui.YellowBold,
	types.SeverityLow:      ui.CyanBold,
	types.SeverityInfo:     ui.Dim,
}

func PrintTerminal(result types.ScanResult) {
	if len(result.Findings) == 0 {
		outcome := ui.GreenBold(ui.Check) +
			" No persistence indicators found."
		if len(result.Skipped) > 0 {
			outcome = "No persistence indicators found " +
				"in the locations that were read."
		}
		fmt.Printf("  %s\n\n", outcome)
		printSummary(result)
		return
	}

	fmt.Printf("  %s\n\n", ui.Dim(ui.HRule(56)))

	for _, f := range result.Findings {
		colorFn := severityColor[f.Severity]
		label := colorFn(
			fmt.Sprintf("[%s]", f.Severity.Label()),
		)
		fmt.Printf("  %s %s\n", label, printable(f.Title))
		fmt.Printf(
			"         %s %s\n",
			ui.Dim("Path:"),
			ui.Cyan(printable(filepath.Join(result.Root, f.Path))),
		)
		if f.Evidence != "" {
			fmt.Printf(
				"         %s %s\n",
				ui.Dim("Evidence:"),
				printable(truncateEvidence(f.Evidence)),
			)
		}
		fmt.Printf(
			"         %s %s\n\n",
			ui.Dim("MITRE:"),
			ui.Blue(f.MITRE),
		)
	}

	printSummary(result)
}

func PrintSkipped(result types.ScanResult) {
	if len(result.Skipped) == 0 {
		return
	}

	fmt.Printf(
		"  %s These locations were not read in full:\n",
		ui.YellowBold("[INCOMPLETE]"),
	)
	for _, s := range result.Skipped {
		fmt.Printf(
			"         %s %s\n",
			ui.Cyan(printable(filepath.Join(result.Root, s.Path))),
			ui.Dim("("+s.Reason+")"),
		)
	}
	fmt.Println()
}

func printSummary(result types.ScanResult) {
	PrintSkipped(result)

	s := result.Summary
	fmt.Printf("  %s\n", ui.Dim(ui.HRule(56)))
	fmt.Printf(
		"  %s %s %s %s %s %s %s %s %s %s\n",
		ui.Dim("Summary:"),
		ui.HiRedBold(fmt.Sprintf("%d", s.Critical)),
		ui.Dim("critical"),
		ui.RedBold(fmt.Sprintf("%d", s.High)),
		ui.Dim("high"),
		ui.YellowBold(fmt.Sprintf("%d", s.Medium)),
		ui.Dim("medium"),
		ui.CyanBold(fmt.Sprintf("%d", s.Low)),
		ui.Dim("low"),
		ui.Dim(fmt.Sprintf("%d info", s.Info)),
	)
	fmt.Printf(
		"  %s Completed in %dms\n\n",
		ui.Dim(ui.Timer),
		result.DurationMs,
	)
}

const maxEvidenceLen = 100

func truncateEvidence(s string) string {
	count := 0
	for i := range s {
		if count == maxEvidenceLen {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
	}
	return b.String()
}
