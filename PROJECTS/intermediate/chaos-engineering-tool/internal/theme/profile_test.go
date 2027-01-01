/*
©AngelaMos | 2026
profile_test.go

Tests for when khaos prints color, and when it must not

Tests:
  NO_COLOR counts with any value, even 0, but not if it is empty
  With NO_COLOR or Plain() no escape sequence is left, even with forced color
  Forced color is printed, or the test before would prove nothing

Connects to:
  profile.go - the code under test
  gradient.go - Fg() makes the colored text
*/

package theme

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

const sample = "khaos"

func TestNoColorRequested(t *testing.T) {
	cases := []struct {
		name    string
		environ []string
		want    bool
	}{
		{"absent", []string{"TERM=xterm-256color"}, false},
		{"set to one", []string{"NO_COLOR=1"}, true},
		{"set to zero is still set", []string{"NO_COLOR=0"}, true},
		{"set to arbitrary value", []string{"NO_COLOR=please"}, true},
		{"present but empty means color allowed", []string{"NO_COLOR="}, false},
		{"prefix match must not count", []string{"NO_COLORS=1"}, false},
		{"suffix match must not count", []string{"XNO_COLOR=1"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := noColorRequested(tc.environ); got != tc.want {
				t.Fatalf(
					"noColorRequested(%q) = %v, want %v",
					tc.environ,
					got,
					tc.want,
				)
			}
		})
	}
}

func forcing(extra ...string) []string {
	return append(
		extra,
		"CLICOLOR_FORCE=1", "COLORTERM=truecolor", "TERM=xterm-256color",
	)
}

func TestNoEscapeSequenceSurvivesWithoutColor(t *testing.T) {
	for name, writer := range map[string]func(io.Writer) io.Writer{
		"NO_COLOR beats CLICOLOR_FORCE": func(w io.Writer) io.Writer {
			return NewWriter(w, forcing("NO_COLOR=1"))
		},
		"a plain writer in front of one that keeps color": func(
			w io.Writer,
		) io.Writer {
			return Plain(NewWriter(w, forcing()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if _, err := io.WriteString(
				writer(&buf), Fg(BrandDeep, sample),
			); err != nil {
				t.Fatalf("write: %v", err)
			}

			if got := buf.String(); got != sample {
				t.Fatalf(
					"got %q, want %q with no escape sequences at all",
					got,
					sample,
				)
			}
		})
	}
}

func TestNewWriterKeepsColorWhenForced(t *testing.T) {
	var buf bytes.Buffer
	if _, err := io.WriteString(
		NewWriter(&buf, forcing()), Fg(BrandDeep, sample),
	); err != nil {
		t.Fatalf("write: %v", err)
	}

	if !strings.Contains(buf.String(), "\x1b[") {
		t.Fatal(
			"no escape sequence survived, so the stripping tests above prove nothing",
		)
	}
}
