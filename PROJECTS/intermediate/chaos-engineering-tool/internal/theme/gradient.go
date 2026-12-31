/*
©AngelaMos | 2026
gradient.go

Puts color into text, and a gradient into the lines of the banner

The colors are always written in full. The writer from profile.go reduces them
to what the terminal can show, or takes them out.

Key exports:
  Fg - One text in one color
  Block, Ramp - Lines that get lighter from top to bottom, and their colors

Connects to:
  palette.go - has the colors
  banner.go - colors the wordmark with Block()
  print.go, experiment.go (cli) and others - color what they print with Fg()
*/

package theme

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

const newline = '\n'

func Ramp(steps int) []color.Color {
	return lipgloss.Blend1D(
		steps,
		lipgloss.Color(string(BrandDeep)),
		lipgloss.Color(string(BrandLight)),
	)
}

func Block(lines []string) string {
	if len(lines) == 0 {
		return ""
	}

	ramp := Ramp(len(lines))

	var b strings.Builder
	for i, line := range lines {
		b.WriteString(lipgloss.NewStyle().Foreground(ramp[i]).Render(line))
		if i < len(lines)-1 {
			b.WriteRune(newline)
		}
	}

	return b.String()
}

func Fg(c Color, s string) string {
	return lipgloss.NewStyle().Foreground(lipgloss.Color(string(c))).Render(s)
}
