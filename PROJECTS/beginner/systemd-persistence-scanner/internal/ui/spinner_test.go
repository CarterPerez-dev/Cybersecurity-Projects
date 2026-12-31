/*
©AngelaMos | 2026
spinner_test.go

Tests for what the spinner writes

spin lets it run for a second of fake time, with a file as stdout. The spinner
only asks color.NoColor whether it is on a terminal, so the tests set that.

Tests:
  Without a terminal it writes nothing
  On a terminal it shows every frame and clears the line at the end
  The cursor is never hidden, because Ctrl-C would leave it that way

Connects to:
  spinner.go - the code under test
*/

package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fatih/color"
)

func spin(t *testing.T, onTerminal bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdout")
	out, err := os.Create(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}

	stdout, noColor := os.Stdout, color.NoColor
	os.Stdout, color.NoColor = out, !onTerminal
	defer func() { os.Stdout, color.NoColor = stdout, noColor }()

	synctest.Test(t, func(*testing.T) {
		spinner := NewSpinner("Scanning")
		spinner.Start()
		time.Sleep(time.Second)
		spinner.Stop()
	})

	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSpinner_SilentWithoutATerminal(t *testing.T) {
	if out := spin(t, false); out != "" {
		t.Errorf("wrote %q", out)
	}
}

func TestSpinner_LeavesTheTerminalAsItWas(t *testing.T) {
	const hideCursor = "\x1b[?25l"

	out := spin(t, true)
	for _, frame := range frames {
		if !strings.Contains(out, frame) {
			t.Errorf("animation lacks the frame %s: %q", frame, out)
		}
	}
	if strings.Contains(out, hideCursor) {
		t.Errorf("an interrupted scan leaves no cursor: %q", out)
	}
	if !strings.HasSuffix(out, "\r"+strings.Repeat(" ", 80)+"\r") {
		t.Errorf("line is not cleared at the end: %q", out)
	}
}
