/*
©AngelaMos | 2026
print.go

The kinds of lines that the commands print: text, note, event, and fix

say prints a sentence, note a dimmer one, event puts a colored mark in front,
and fixLine says what to do about a refusal. reverting prints each fault as it
is reverted, and what is not as it was before, such as a new address.

Connects to:
  inject.go, reclaim.go, rangecmd.go, experiment.go - print through these
  targets.go - calls fixLine() for a refused container
  session.go (run) - calls the Progress function that reverting() returns
  render.go, palette.go - have the indents and the colors
*/

package cli

import (
	"fmt"
	"io"

	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/render"
	"github.com/CarterPerez-dev/khaos/internal/run"
	"github.com/CarterPerez-dev/khaos/internal/theme"
)

const (
	lineLayout  = "%s%s\n"
	eventLayout = "%s%s  %s\n"

	subjectFormat = "%s on %s"
	faultFormat   = "%s on %s: %v"
	leaseFormat   = "%s on %s (run %s, lease %s)"
)

func say(out io.Writer, text string) {
	fmt.Fprintf(
		out,
		lineLayout,
		render.Indent,
		theme.Fg(theme.TextNormal, text),
	)
}

func note(out io.Writer, text string) {
	fmt.Fprintf(out, lineLayout, render.Indent, theme.Fg(theme.TextDim, text))
}

func event(out io.Writer, mark string, markColor theme.Color, text string) {
	fmt.Fprintf(out, eventLayout, render.Indent,
		theme.Fg(markColor, mark), theme.Fg(theme.TextNormal, text))
}

func fixLine(out io.Writer, fix string) {
	if fix == "" {
		return
	}
	fmt.Fprintf(
		out,
		lineLayout,
		render.FixIndent,
		theme.Fg(theme.TextBright, render.FixPrefix+fix),
	)
}

func subject(kind, target string) string {
	return fmt.Sprintf(subjectFormat, kind, target)
}

func reverting(out io.Writer) run.Progress {
	return func(record journal.Record, failure error) {
		if failure != nil {
			event(out, markError, theme.StatusError, fmt.Sprintf(
				faultFormat, record.Kind, record.TargetName, failure,
			))

			return
		}

		event(
			out,
			markRevert,
			theme.StatusOK,
			subject(record.Kind, record.TargetName),
		)
		remainder(out, record)
	}
}

func remainder(out io.Writer, record journal.Record) {
	if record.Detail != "" {
		note(out, record.Detail)
	}
}
