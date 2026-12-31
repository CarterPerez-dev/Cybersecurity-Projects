/*
©AngelaMos | 2026
render.go

Pads and cuts text to a width in terminal columns

A character can take two columns, as in Japanese, so nothing here counts bytes.
Cell() cuts a text two columns before its cell ends, which keeps it apart from
the next one. A name that somebody has to type again must not be cut, so its
column gets the width that Fit() returns. Cut a text before you color it,
because the code that ends the color would be cut as well.

Key exports:
  Cell, Fit - A cell of a table, and a width that leaves every name whole
  Pad, Truncate, Width - What they are made of
  Indent, FixIndent, FixPrefix - What khaos puts in front of a line

Connects to:
  experiment.go (cli), targets.go - print their tables with Cell() and Fit()
  doctor.go (cli), print.go - use the indents, and doctor.go also Pad()
*/

package render

import (
	"strings"

	"charm.land/lipgloss/v2"
)

const (
	Indent    = "  "
	FixIndent = "       "
	FixPrefix = "fix: "

	Gutter   = 2
	ellipsis = "..."
	space    = " "
)

func Width(s string) int {
	return lipgloss.Width(s)
}

func Pad(s string, width int) string {
	used := Width(s)
	if used >= width {
		return s
	}
	return s + strings.Repeat(space, width-used)
}

func Truncate(s string, width int) string {
	if width <= 0 {
		return ""
	}

	if Width(s) <= width {
		return s
	}

	marker := []rune(ellipsis)
	if width <= len(marker) {
		return string(marker[:width])
	}

	runes := []rune(s)
	for len(runes) > 0 {
		runes = runes[:len(runes)-1]
		if candidate := string(runes) + ellipsis; Width(candidate) <= width {
			return candidate
		}
	}

	return ellipsis
}

func Cell(s string, width int) string {
	return Pad(Truncate(s, width-Gutter), width)
}

func Fit(width int, s string) int {
	return max(width, Width(s)+Gutter)
}
