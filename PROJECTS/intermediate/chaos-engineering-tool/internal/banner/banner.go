/*
©AngelaMos | 2026
banner.go

The khaos banner: the wordmark with the tagline, the version and the author

The art is in khaos.ascii, which the compiler embeds. That file has no header,
because every line in it is printed. Its rows get lighter from top to bottom.

Key exports:
  Write - Prints the whole banner
  Render, Lines - The same as a string, and only the rows of the art

Connects to:
  shell.go, root.go (cli) - print it in the console and for `khaos banner`
  gradient.go, palette.go - have the colors
  version.go - has the tagline, the version and the author
*/

package banner

import (
	_ "embed"
	"io"
	"strings"

	"github.com/CarterPerez-dev/khaos/internal/theme"
	"github.com/CarterPerez-dev/khaos/internal/version"
)

//go:embed khaos.ascii
var art string

const (
	indent  = "  "
	metaGap = "   "
	nl      = "\n"
)

func Lines() []string {
	return strings.Split(strings.TrimRight(art, nl), nl)
}

func Render() string {
	var b strings.Builder

	b.WriteString(theme.Block(Lines()))
	b.WriteString(nl)
	b.WriteString(nl)

	b.WriteString(indent)
	b.WriteString(theme.Fg(theme.TextDim, version.Tagline))
	b.WriteString(metaGap)
	b.WriteString(theme.Fg(theme.TextBright, version.Version()))
	b.WriteString(nl)

	b.WriteString(indent)
	b.WriteString(theme.Fg(theme.TextDim, version.Author))
	b.WriteString(nl)

	return b.String()
}

func Write(w io.Writer) error {
	_, err := io.WriteString(w, Render())
	return err
}
