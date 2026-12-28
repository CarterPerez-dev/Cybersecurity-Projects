// ©AngelaMos | 2026
// profile.go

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
