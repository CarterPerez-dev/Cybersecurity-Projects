/*
©AngelaMos | 2026
terminal_test.go

Tests for what revealed payloads and error messages can do to a terminal

The hostile payloads would change the window title, write to the clipboard or
overwrite a line. The hostile PDF has such sequences in its /PageMode.

Tests:
  reveal refuses them on a terminal, but writes them to a file or a pipe
  capacity and hide print the name from the PDF with the sequences escaped
  An error starts with the name of the program and keeps its line breaks
  Text with line breaks, tabs and an emoji is printed as it is

Connects to:
  io.go, root.go, report.go - the code under test
  cli_test.go - has run() and makeTextCover()
*/

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/crypha/internal/report"
)

func stubStdout(t *testing.T, terminal bool) {
	t.Helper()
	orig := stdoutIsTerminal
	t.Cleanup(func() { stdoutIsTerminal = orig })
	stdoutIsTerminal = func() bool { return terminal }
}

func TestRevealKeepsControlSequencesOffTheTerminal(t *testing.T) {
	const clipboardWrite = "\x1b]52;c;cm0gLXJmIH4=\x07"
	payloads := map[string]string{
		"window title":        "hi\x1b]0;OWNED\x07",
		"clipboard write":     clipboardWrite,
		"erased line":         "real text\x1b[2K\rnothing hidden here",
		"overwritten line":    "real text\rfake",
		"binary":              "\xff\xfe\x00\x01",
		"8-bit control codes": "x\u009b2Jy",
	}
	for name, message := range payloads {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			source, stego := filepath.Join(dir, "message"), filepath.Join(dir, "stego.txt")
			if err := os.WriteFile(source, []byte(message), 0o600); err != nil {
				t.Fatalf("write message: %v", err)
			}
			if _, _, err := run(t, "", "hide", "--format", "text", "-i", makeTextCover(t, dir), "-o", stego, "-f", source); err != nil {
				t.Fatalf("hide: %v", err)
			}

			stubStdout(t, true)
			if out, _, err := run(t, "", "reveal", stego); !errors.Is(err, errUnsafeForTTY) || out != "" {
				t.Errorf("reveal on a terminal = %q, %v, want errUnsafeForTTY and no output", out, err)
			}
			saved := filepath.Join(dir, "saved")
			if _, _, err := run(t, "", "reveal", stego, "-o", saved); err != nil {
				t.Errorf("reveal -o on a terminal: %v", err)
			}
			if got, err := os.ReadFile(saved); err != nil || !bytes.Equal(got, []byte(message)) {
				t.Errorf("saved payload = %q, %v, want %q", got, err, message)
			}

			stubStdout(t, false)
			if out, _, err := run(t, "", "reveal", stego); err != nil || out != message {
				t.Errorf("reveal into a pipe = %q, %v, want %q", out, err, message)
			}
		})
	}
}

func TestErrorsKeepControlSequencesOffTheTerminal(t *testing.T) {
	const pageMode = "#1b#5d0;OWNED#07#1b#5d52;c;cm0gLXJmIH4K#07#1b#5b2K#0dnothing#20wrong#20here"
	hostile := "%PDF-1.7\n" +
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /PageMode /" + pageMode + " >>\nendobj\n" +
		"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
		"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>\nendobj\n" +
		"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
	dir := t.TempDir()
	cover := filepath.Join(dir, "hostile.pdf")
	if err := os.WriteFile(cover, []byte(hostile), 0o600); err != nil {
		t.Fatalf("write cover: %v", err)
	}

	printed := map[string]string{}
	for _, args := range [][]string{{"capacity", cover}, {"capacity", cover, "--format", "pdf"}, {"capacity", cover, "--json"}} {
		out, _, err := run(t, "", args...)
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		printed[strings.Join(args, " ")] = out
	}
	_, _, err := run(t, "", "hide", "--format", "pdf", "-i", cover, "-o", filepath.Join(dir, "stego.pdf"), "-m", secret)
	if err == nil {
		t.Fatal("hide accepted the hostile cover")
	}
	printed["hide"] = errorText(err)

	for command, text := range printed {
		if !report.TerminalSafe([]byte(text)) || !strings.Contains(text, "x1b]52;c;") {
			t.Errorf("%s prints %q, want the name with its control characters escaped", command, text)
		}
	}
}

func TestErrorTextNamesTheProgramAndKeepsItsLines(t *testing.T) {
	_, _, err := run(t, "", "hid")
	if err == nil {
		t.Fatal("an unknown command was accepted")
	}
	if text := errorText(err); !strings.HasPrefix(text, "crypha: unknown command") || !strings.Contains(text, "\n\thide\n") {
		t.Errorf("error text = %q, want the suggestion on its own line", text)
	}
}

func TestRevealPrintsTextOnTheTerminal(t *testing.T) {
	stubStdout(t, true)
	dir := t.TempDir()
	stego := filepath.Join(dir, "stego.txt")
	message := "line one\n\tcaf\u00e9 \U0001F600\r\nline three"
	if _, _, err := run(t, "", "hide", "--format", "text", "-i", makeTextCover(t, dir), "-o", stego, "-m", message); err != nil {
		t.Fatalf("hide: %v", err)
	}
	if out, _, err := run(t, "", "reveal", stego); err != nil || out != message {
		t.Fatalf("reveal = %q, %v, want %q", out, err, message)
	}
}
