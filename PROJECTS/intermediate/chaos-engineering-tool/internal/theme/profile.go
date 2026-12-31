/*
©AngelaMos | 2026
profile.go

Decides whether khaos prints color, and takes color out

NewWriter() checks NO_COLOR itself and accepts any value that is not empty. The
library colorprofile ignores a value like yes, prefers CLICOLOR_FORCE in a pipe,
and leaves reset sequences in the text. Without NO_COLOR it is up to that
library, which looks at the terminal and at the other variables.

Key exports:
  NewWriter, Plain - A writer that decides, and one that never prints color

Connects to:
  main.go (khaos), root.go - wrap stdout, and once more for --no-color
  colors.sh - checks the finished binary
*/

package theme

import (
	"io"
	"strings"

	"github.com/charmbracelet/colorprofile"
)

const (
	envNoColor = "NO_COLOR"
	envSep     = "="
)

func NewWriter(w io.Writer, environ []string) *colorprofile.Writer {
	if noColorRequested(environ) {
		return Plain(w)
	}

	return colorprofile.NewWriter(w, environ)
}

func Plain(w io.Writer) *colorprofile.Writer {
	return &colorprofile.Writer{Forward: w, Profile: colorprofile.NoTTY}
}

func noColorRequested(environ []string) bool {
	for _, entry := range environ {
		name, value, ok := strings.Cut(entry, envSep)
		if ok && name == envNoColor {
			return value != ""
		}
	}
	return false
}
