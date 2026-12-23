/*
©AngelaMos | 2026
printable_test.go

Tests for ui/printable.go

Tests:
  Text, tabs, and letters and symbols outside ASCII stay as they are
  Control characters, text direction marks, and invisible characters are
    written out as escapes
  Bytes that are not UTF-8 never come out raw
*/

package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrintable(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		text string
		want string
	}{
		"text":                 {`key = "a\n" # ünï`, `key = "a\n" # ünï`},
		"other scripts":        {"密码 = пароль", "密码 = пароль"},
		"tab":                  {"\tkey\t= 1", "\tkey\t= 1"},
		"escape sequence":      {"a\x1b[2Jb", `a\x1b[2Jb`},
		"line ends":            {"a\r\nb", `a\r\nb`},
		"backspace and delete": {"ab\b\x7f", `ab\b\x7f`},
		"one-byte sequence":    {"\u009b2J", `\u009b2J`},
		"text direction":       {"\u202egnp.py", `\u202egnp.py`},
		"zero-width space":     {"pass\u200bword", `pass\u200bword`},
		"tag character":        {"a\U000e0041", `a\U000e0041`},
		"invalid utf-8":        {"a\x9b2J", "a\ufffd2J"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, Printable(tc.text))
		})
	}
}
