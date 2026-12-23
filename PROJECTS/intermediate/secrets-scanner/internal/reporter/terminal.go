/*
©AngelaMos | 2026
terminal.go

Colored terminal output reporter

Renders findings sorted by severity with color-coded severity labels, file
paths with line numbers, masked secrets, entropy scores, truncated commit
SHAs, and HIBP breach status. Prints a summary footer with file, rule, and
finding counts. Uses errWriter to accumulate errors across multiple Fprintf
calls without interrupting output mid-render.

A mask never shows more than half of a secret, and shows nothing of one under
16 characters. The context line is the source line with every secret of the
scan masked, not only the one being reported. The longest secret is replaced
first: where one secret starts like another, masking the shorter one first
would leave the rest of the longer one readable. A line can be as long as the
file and hold thousands of secrets, so Report masks it for the first finding on
it and reuses the result for the ones that follow.

Whatever comes from a scanned file or a commit is printed with ui.Printable. A
new field that shows such text needs it too, or the file decides what the
terminal does.

Connects to:
  reporter/reporter.go - returned by New("terminal")
  ui/color.go - uses color functions for styled output
  ui/printable.go - uses Printable for text from the scanned files
  ui/symbol.go - uses Arrow, Diamond, Warning, Check, Shield constants
  pkg/types/types.go - reads ScanResult and Finding fields
*/

package reporter

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/CarterPerez-dev/portia/internal/ui"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

type Terminal struct{}

type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) printf(format string, args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, args...)
}

func (ew *errWriter) println(args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintln(ew.w, args...)
}

func (t *Terminal) Report(
	w io.Writer, result *types.ScanResult,
) error {
	ew := &errWriter{w: w}

	if len(result.Findings) == 0 {
		ew.printf("\n%s %s\n\n",
			ui.Check,
			ui.Green("No secrets detected"),
		)
		t.printSummary(ew, result)
		return ew.err
	}

	ew.printf("\n%s %s\n\n",
		ui.Warning,
		ui.RedBold(fmt.Sprintf(
			"%d secret(s) detected",
			len(result.Findings),
		)),
	)

	sorted := make([]types.Finding, len(result.Findings))
	copy(sorted, result.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Severity.Rank() < sorted[j].Severity.Rank()
	})

	masker := contextMasker(result.Findings)
	var line, context string
	for i, f := range sorted {
		if i > 0 {
			ew.println()
		}
		if f.LineContent != line {
			line = f.LineContent
			context = truncateLine(masker.Replace(line), contextLength)
		}
		t.printFinding(ew, &f, context)
	}

	t.printSummary(ew, result)
	return ew.err
}

func contextMasker(findings []types.Finding) *strings.Replacer {
	secrets := make([]string, 0, len(findings))
	for _, f := range findings {
		if f.Secret != "" {
			secrets = append(secrets, f.Secret)
		}
	}

	sort.Slice(secrets, func(i, j int) bool {
		return len(secrets[i]) > len(secrets[j])
	})

	pairs := make([]string, 0, 2*len(secrets))
	for _, secret := range secrets {
		pairs = append(pairs, secret, maskSecret(secret))
	}
	return strings.NewReplacer(pairs...)
}

func (t *Terminal) printFinding(
	ew *errWriter, f *types.Finding, context string,
) {
	sevColor := severityColor(f.Severity)

	ew.printf("%s %s - %s\n",
		ui.HiGreen(ui.Diamond),
		sevColor(f.Severity.String()),
		ui.HiWhite(f.Description),
	)

	ew.printf("  %s %s %s\n",
		ui.Green(ui.Arrow), ui.HiBlue("Rule:    "), ui.Cyan(f.RuleID))
	ew.printf("  %s %s %s\n",
		ui.Green(ui.Arrow), ui.HiBlue("File:    "),
		ui.WhiteBold(fmt.Sprintf(
			"%s:%d", ui.Printable(f.FilePath), f.LineNumber,
		)))
	ew.printf(
		"  %s %s %s\n",
		ui.Green(
			ui.Arrow,
		),
		ui.HiBlue("Secret:  "),
		ui.YellowBold(ui.Printable(maskSecret(f.Secret))),
	)

	if f.Entropy > 0 {
		ew.printf("  %s %s %s\n",
			ui.Green(ui.Arrow), ui.HiBlue("Entropy: "),
			ui.HiGreenUnderline(fmt.Sprintf("%.2f bits", f.Entropy)))
	}

	if f.CommitSHA != "" {
		ew.printf("  %s %s %s\n",
			ui.Green(ui.Arrow), ui.HiBlue("Commit:  "),
			ui.Magenta(truncateSHA(f.CommitSHA)))
	}
	if f.Author != "" {
		ew.printf("  %s %s %s\n",
			ui.Green(ui.Arrow), ui.HiBlue("Author:  "),
			ui.Printable(f.Author))
	}

	switch f.HIBPStatus {
	case types.HIBPBreached:
		ew.printf("  %s Breached: %s (%d occurrences)\n",
			ui.Warning,
			ui.RedBold("FOUND IN BREACHES"),
			f.BreachCount,
		)
	case types.HIBPClean:
		ew.printf("  %s HIBP:     %s\n",
			ui.Shield, ui.Green("not found in breaches"))
	case types.HIBPError:
		ew.printf("  %s HIBP:     %s\n",
			ui.Warning,
			ui.Yellow("lookup failed, breach status unknown"))
	case types.HIBPUnchecked, types.HIBPSkipped:
	}

	if context != "" {
		ew.printf("  %s %s %s\n",
			ui.Green(ui.Arrow), ui.HiBlue("Context: "),
			ui.RedItalic(ui.Printable(context)))
	}
}

func (t *Terminal) printSummary(
	ew *errWriter, result *types.ScanResult,
) {
	ew.printf("\n%s\n", ui.HRule(50))
	ew.printf("  %s %s\n",
		ui.HiBlueBold("Scan completed in"),
		ui.GreenItalic(result.Duration.Round(1e6).String()))
	ew.printf("  %s %s\n",
		ui.HiBlueBold("Files:   "),
		ui.HiCyanItalic(fmt.Sprintf("%d", result.TotalFiles)))
	ew.printf("  %s %s\n",
		ui.HiBlueBold("Rules:   "),
		ui.HiCyanItalic(fmt.Sprintf("%d", result.TotalRules)))
	ew.printf("  %s %s\n",
		ui.HiBlueBold("Findings:"),
		findingsColor(len(result.Findings)))

	if result.HIBPChecked+result.HIBPFailed > 0 {
		ew.printf("  HIBP:     %d checked, %s breached",
			result.HIBPChecked,
			breachColor(result.HIBPBreached))
		if result.HIBPFailed > 0 {
			ew.printf(", %s", ui.Yellow(
				fmt.Sprintf("%d failed", result.HIBPFailed),
			))
		}
		ew.println()
	}
	ew.printf("%s\n\n", ui.HRule(50))
}

func severityColor(
	sev types.Severity,
) func(a ...interface{}) string {
	switch sev {
	case types.SeverityCritical:
		return ui.RedBold
	case types.SeverityHigh:
		return ui.Red
	case types.SeverityMedium:
		return ui.Yellow
	case types.SeverityLow:
		return ui.Blue
	default:
		return ui.Blue
	}
}

func findingsColor(count int) string {
	s := fmt.Sprintf("%d", count)
	if count > 0 {
		return ui.RedBold(s)
	}
	return ui.Green(s)
}

func breachColor(count int) string {
	s := fmt.Sprintf("%d", count)
	if count > 0 {
		return ui.RedBold(s)
	}
	return ui.Green(s)
}

const (
	contextLength = 100

	edgeFrom     = 16
	edge         = 4
	wideEdgeFrom = 24
	wideEdge     = 6
	maxStars     = 32
)

func maskSecret(secret string) string {
	runes := []rune(secret)
	visible := 0
	switch {
	case len(runes) >= wideEdgeFrom:
		visible = wideEdge
	case len(runes) >= edgeFrom:
		visible = edge
	}
	return string(runes[:visible]) +
		strings.Repeat("*", min(len(runes)-2*visible, maxStars)) +
		string(runes[len(runes)-visible:])
}

func truncateSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func truncateLine(line string, maxLen int) string {
	runes := []rune(strings.TrimSpace(line))
	if len(runes) <= maxLen {
		return string(runes)
	}
	return string(runes[:maxLen-3]) + "..."
}
