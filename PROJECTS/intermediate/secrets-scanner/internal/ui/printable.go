/*
©AngelaMos | 2026
printable.go

Makes text from scanned files safe to print on a terminal

File names, source lines, commit authors, and the config file come from the
repository that is being scanned, and a terminal obeys the control characters
in them. A comment in a source file could move the cursor up and erase the
finding above it. Errors quote such text as well, so those about a config file
or a scan are escaped where the command returns them. Line breaks are escaped
too, which is why cli.Execute cannot do it for every error: cobra uses them.

Key exports:
  Printable - writes every invisible character of a text as an escape, such as
    \x1b, and leaves tabs alone

Connects to:
  reporter/terminal.go - prints paths, secrets, authors, and source lines
  engine/pipeline.go - prints the file list of verbose mode
  cli/root.go - prints errors about the config file
  cli/scan.go - prints scan errors and the paths that could not be read
  cli/config.go - prints values from a config file
*/

package ui

import (
	"strconv"
	"strings"
	"unicode"
)

func Printable(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '\t' || unicode.IsGraphic(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
	}
	return b.String()
}
