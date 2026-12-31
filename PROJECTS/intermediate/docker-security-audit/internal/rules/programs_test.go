/*
©AngelaMos | 2026
programs_test.go

Tests: how much text printf can make of a short script

What programs run and print is tested in whole scripts.

Tests:
  TestPrintedText_EndsAtTheLimit - a format is repeated for every argument, so
the text can be thousands of times as long as the script

Connects to:
  programs.go - under test
  sudo_test.go, downloads_test.go - the whole scripts
*/

package rules

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrintedText_EndsAtTheLimit(t *testing.T) {
	const (
		line  = "sudo %s\n"
		limit = 1000
	)
	values := slices.Repeat([]string{"make"}, limit)
	arguments := slices.Concat([]string{line}, values)

	text := printedText("printf", arguments, limit)
	assert.Contains(t, text, "sudo make\nsudo make\n")
	assert.InDelta(t, limit, len(text), float64(2*len(line)))
}
