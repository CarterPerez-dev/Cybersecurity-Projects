/*
©AngelaMos | 2026
inputs_test.go

Tests that what the user exports, pastes, or loads reaches the engine unchanged, or is refused with the reason

hideWizardAt walks through the wizard up to the stage that a test needs, and
textFields opens each of its five text fields.

Tests:
  CRYPHA_PASSPHRASE encrypts and unlocks as it is, unless another key is typed
  A paste is kept as it is or refused, from the terminal and with ctrl+v
  A file that nobody waits for any more is dropped, and the last choice wins
  If the measurement finds a problem, the review step says what it is
  Control characters in a revealed payload lead to a hex preview

Connects to:
  update.go, secure.go, model.go, view.go - the code under test
  tui_test.go, review_test.go - have the helpers step(), shown() and others
*/

package tui

import (
	"bytes"
	"errors"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	imagecarrier "github.com/CarterPerez-dev/crypha/internal/carrier/image"
	"github.com/CarterPerez-dev/crypha/internal/carrier/pdf"
	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/engine"
	"github.com/CarterPerez-dev/crypha/internal/payload"
	"github.com/CarterPerez-dev/crypha/internal/report"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

const (
	hiddenText  = "top secret"
	exportedKey = "correct horse battery staple"
)

func paste(text string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text), Paste: true}
}

func hideWizardAt(t *testing.T, want stage, format string, cover []byte) Model {
	t.Helper()
	m := ready()
	for m.stage != want {
		before := m.stage
		switch m.stage {
		case stageFormat:
			m = pickFormat(t, m, format)
		case stagePayload:
			m, _ = step(m, typeText(hiddenText))
		case stageSave:
			m.outPath.SetValue(filepath.Join(t.TempDir(), "stego"))
		}
		switch m.stage {
		case stageCover:
			m, _ = step(m, fileLoadedMsg{origin: stageCover, path: "cover", data: cover})
		case stageSave:
			m = settle(step(m, keyEnter()))
		default:
			m, _ = step(m, keyEnter())
		}
		if m.stage == before {
			t.Fatalf("the wizard does not get past stage %v: %v", m.stage, m.err)
		}
	}
	return m
}

func revealWizard(t *testing.T, stego []byte) Model {
	t.Helper()
	m := ready()
	m, _ = step(m, keyDown())
	m, _ = step(m, keyEnter())
	m, _ = step(m, keyEnter())
	m, cmd := step(m, fileLoadedMsg{origin: stageCover, path: "stego", data: stego})
	return finishRun(t, m, cmd)
}

func sealedStego(t *testing.T, key string) []byte {
	t.Helper()
	var stego bytes.Buffer
	if _, err := engine.Hide(engine.HideRequest{
		Format:  "image",
		Cover:   bytes.NewReader(makePNG(t, 64, 64)),
		Payload: []byte(hiddenText),
		Out:     &stego,
		Options: payload.Options{Passphrase: []byte(key)},
	}); err != nil {
		t.Fatalf("hide: %v", err)
	}
	return stego.Bytes()
}

func plainPDF(t *testing.T) []byte {
	t.Helper()
	const pageJSON = `{"pages": {"1": {"content": {}}}}`
	var plain bytes.Buffer
	if err := api.Create(t.Context(), nil, strings.NewReader(pageJSON), &plain, model.NewDefaultConfiguration()); err != nil {
		t.Fatalf("create pdf: %v", err)
	}
	return plain.Bytes()
}

func lockedPDF(t *testing.T) []byte {
	t.Helper()
	const aesKeyBits = 256
	var locked bytes.Buffer
	conf := model.NewAESConfiguration("user password", "owner password", aesKeyBits)
	if err := api.Encrypt(t.Context(), bytes.NewReader(plainPDF(t)), &locked, conf); err != nil {
		t.Fatalf("encrypt pdf: %v", err)
	}
	return locked.Bytes()
}

func TestExportedPassphraseEncryptsAsGiven(t *testing.T) {
	keys := map[string]string{
		"ordinary":                       exportedKey,
		"longer than the field, one tab": strings.Repeat("k", 300) + "\ttab",
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			t.Setenv(config.EnvPassphrase, key)
			m := hideWizardAt(t, stageReview, "image", makePNG(t, 64, 64))
			m, cmd := step(m, keyEnter())
			m = finishRun(t, m, cmd)
			stego, err := os.ReadFile(m.outputAt)
			if err != nil {
				t.Fatalf("read stego: %v (engine: %v)", err, m.engineErr)
			}
			if res, err := engine.Reveal(engine.RevealRequest{Stego: stego}); !errors.Is(err, payload.ErrPassphraseRequired) {
				t.Errorf("Reveal without the key = %q, %v, want ErrPassphraseRequired", res.Data, err)
			}
			if res, err := engine.Reveal(engine.RevealRequest{Stego: stego, Passphrase: []byte(key)}); err != nil || string(res.Data) != hiddenText {
				t.Errorf("Reveal with the exported key = %q, %v, want %q", res.Data, err, hiddenText)
			}
		})
	}
}

func TestSecureStepOverridesTheExportedPassphrase(t *testing.T) {
	t.Setenv(config.EnvPassphrase, exportedKey)
	atSecure := hideWizardAt(t, stageSecure, "image", makePNG(t, 64, 64))

	typed, _ := step(atSecure, keyDown())
	typed, _ = step(typed, typeText("typed"))
	typed, _ = step(typed, keyEnter())
	if string(typed.pass) != "typed" {
		t.Errorf("the wizard encrypts with %q, want the typed passphrase", typed.pass)
	}

	off, _ := step(atSecure, keySpace())
	off, _ = step(off, keyEnter())
	if off.stage != stageSave || len(off.pass) != 0 {
		t.Errorf("encryption turned off: stage %v, passphrase %q", off.stage, off.pass)
	}
}

func TestExportedPassphraseUnlocks(t *testing.T) {
	stego := sealedStego(t, exportedKey)
	t.Setenv(config.EnvPassphrase, exportedKey)
	if m := revealWizard(t, stego); m.stage != stageResult || string(m.revealRes.Data) != hiddenText {
		t.Fatalf("stage %v, data %q, err %v, want the payload", m.stage, m.revealRes.Data, m.engineErr)
	}

	t.Setenv(config.EnvPassphrase, "another key")
	m := revealWizard(t, stego)
	if m.stage != stagePassphrase || !strings.Contains(m.View(), "does not unlock") {
		t.Fatalf("a wrong exported key: stage %v, screen:\n%s", m.stage, m.View())
	}
	m, _ = step(m, typeText(exportedKey))
	m, cmd := step(m, keyEnter())
	if m = finishRun(t, m, cmd); string(m.revealRes.Data) != hiddenText {
		t.Fatalf("typed after a wrong exported key: stage %v, err %v", m.stage, m.engineErr)
	}
}

type textField struct {
	name  string
	open  func(t *testing.T) Model
	value func(m Model) string
}

func textFields() []textField {
	return []textField{
		{"message", func(t *testing.T) Model {
			return hideWizardAt(t, stagePayload, "image", makePNG(t, 64, 64))
		}, func(m Model) string { return m.message.Value() }},
		{"passphrase", func(t *testing.T) Model {
			m := hideWizardAt(t, stageSecure, "image", makePNG(t, 64, 64))
			m, _ = step(m, keySpace())
			m, _ = step(m, keyDown())
			return m
		}, func(m Model) string { return m.secure.pass.Value() }},
		{"output path", func(t *testing.T) Model {
			m := hideWizardAt(t, stageSave, "image", makePNG(t, 64, 64))
			m.outPath.SetValue("")
			return m
		}, func(m Model) string { return m.outPath.Value() }},
		{"unlock passphrase", func(t *testing.T) Model {
			return revealWizard(t, sealedStego(t, exportedKey))
		}, func(m Model) string { return m.revPass.Value() }},
		{"save path", func(t *testing.T) Model {
			m := revealWizard(t, sealedStego(t, exportedKey))
			m, _ = step(m, typeText(exportedKey))
			m, cmd := step(m, keyEnter())
			m = finishRun(t, m, cmd)
			m, _ = step(m, typeText("s"))
			m.outPath.SetValue("")
			return m
		}, func(m Model) string { return m.outPath.Value() }},
	}
}

func TestPastedTextIsKeptOrRefused(t *testing.T) {
	texts := []struct {
		text string
		kept bool
	}{
		{"one line, caf\u00e9 \U0001F600", true},
		{strings.Repeat("long ", 200), true},
		{"line one\nline two", false},
		{"trailing newline\n", false},
		{"a\ttab", false},
		{"colour \x1b[31mcodes", false},
		{"replaced \ufffd character", false},
	}
	for _, field := range textFields() {
		t.Run(field.name, func(t *testing.T) {
			empty := field.open(t)
			for _, tc := range texts {
				want := ""
				if tc.kept {
					want = tc.text
				}
				m, _ := step(empty, paste(tc.text))
				if got := field.value(m); got != want || (m.err == nil) != tc.kept {
					t.Errorf("pasting %.20q leaves %.20q (%d of %d bytes), error %v", tc.text, got, len(got), len(tc.text), m.err)
				}
			}
		})
	}
}

func TestClipboardShortcutFollowsTheSameRule(t *testing.T) {
	orig := readClipboard
	t.Cleanup(func() { readClipboard = orig })
	press := func(m Model, text string, err error) Model {
		readClipboard = func() (string, error) { return text, err }
		m, cmd := step(m, tea.KeyMsg{Type: tea.KeyCtrlV})
		for _, msg := range drain(cmd) {
			m, _ = step(m, msg)
		}
		return m
	}
	for _, field := range textFields() {
		t.Run(field.name, func(t *testing.T) {
			empty := field.open(t)
			if m := press(empty, "from the clipboard", nil); field.value(m) != "from the clipboard" || m.err != nil {
				t.Errorf("one line: field %q, error %v", field.value(m), m.err)
			}
			for _, text := range []string{"two\nlines", "latin1 caf\xe9", "pass\ufffdword"} {
				if m := press(empty, text, nil); field.value(m) != "" || m.err == nil {
					t.Errorf("%q: field %q, error %v", text, field.value(m), m.err)
				}
			}
			if m := press(empty, "", errors.New("no clipboard here")); m.err == nil || !strings.Contains(m.err.Error(), "no clipboard here") {
				t.Errorf("unreadable clipboard: error %v", m.err)
			}
		})
	}
	if _, cmd := step(ready(), tea.KeyMsg{Type: tea.KeyCtrlV}); cmd != nil {
		t.Error("the menu reads the clipboard although it has no text field")
	}
}

func TestFileLoadsThatNobodyWaitsForAreDropped(t *testing.T) {
	cover := fileLoadedMsg{origin: stageCover, path: "cover", data: makePNG(t, 64, 64)}
	secret := fileLoadedMsg{origin: stagePayload, path: "secret.bin", data: []byte(hiddenText)}
	atCover := hideWizardAt(t, stageCover, "image", nil)
	atMessage := hideWizardAt(t, stagePayload, "image", cover.data)

	twice, _ := step(atCover, cover)
	twice, _ = step(twice, cover)
	if twice.stage != stagePayload {
		t.Errorf("a cover loaded twice leads to stage %v, want the message step", twice.stage)
	}

	twice, _ = step(atMessage, keyTab())
	twice, _ = step(twice, secret)
	twice, _ = step(twice, secret)
	if twice.stage != stageSecure {
		t.Errorf("a payload file loaded twice leads to stage %v, want the encryption step", twice.stage)
	}

	left, _ := step(atCover, keyEsc())
	left, _ = step(left, cover)
	if left.stage != stageFormat {
		t.Errorf("a cover loaded after esc leads to stage %v, want to stay at the carrier list", left.stage)
	}

	typing, _ := step(atMessage, keyTab())
	typing, _ = step(typing, keyTab())
	typing, _ = step(typing, secret)
	if typing.stage != stagePayload {
		t.Errorf("a payload file loaded after returning to the message leads to stage %v", typing.stage)
	}

	failed, _ := step(atMessage, fileLoadedMsg{origin: stageCover, path: "gone", err: os.ErrNotExist})
	if failed.err != nil {
		t.Errorf("a failed load from the previous step shows %q at the message step", failed.err)
	}
}

func TestLastChosenFileWins(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"first.png", "second.png"} {
		if err := os.WriteFile(filepath.Join(dir, name), makePNG(t, 64, 64), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	m := hideWizardAt(t, stageCover, "image", nil)
	m.files.CurrentDirectory = dir
	for _, msg := range drain(m.files.Init()) {
		m, _ = step(m, msg)
	}

	m, loadFirst := step(m, keyEnter())
	m, _ = step(m, keyDown())
	m, loadSecond := step(m, keyEnter())
	for _, msg := range append(drain(loadFirst), drain(loadSecond)...) {
		m, _ = step(m, msg)
	}
	if m.stage != stagePayload || filepath.Base(m.coverPath) != "second.png" {
		t.Fatalf("stage %v with cover %q, want the message step with second.png", m.stage, m.coverPath)
	}
}

func TestStegoLoadedTwiceStillAsksForThePassphrase(t *testing.T) {
	loaded := fileLoadedMsg{origin: stageCover, path: "stego", data: sealedStego(t, exportedKey)}
	m := ready()
	m, _ = step(m, keyDown())
	m, _ = step(m, keyEnter())
	m, _ = step(m, keyEnter())
	m, cmd := step(m, loaded)
	m, _ = step(m, loaded)
	if m = finishRun(t, m, cmd); m.stage != stagePassphrase {
		t.Fatalf("stage %v, err %v, want the passphrase prompt", m.stage, m.engineErr)
	}
}

func TestReviewNamesTheProblem(t *testing.T) {
	const overCompressLimit = 256<<20 + 1
	encrypt := func(m *Model) {
		m.pass = []byte(exportedKey)
		m.secure.encrypt = true
		m.secure.pass.SetValue(exportedKey)
	}
	var deep bytes.Buffer
	if err := png.Encode(&deep, image.NewNRGBA64(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	cases := []struct {
		name   string
		format string
		cover  []byte
		change func(m *Model)
		want   error
	}{
		{"fits", "image", makePNG(t, 64, 64), func(*Model) {}, nil},
		{"unusable cover", "image", deep.Bytes(), func(*Model) {}, imagecarrier.Err16Bit},
		{"locked pdf", "pdf", lockedPDF(t), func(*Model) {}, pdf.ErrLocked},
		{"locked pdf, append", "pdf", lockedPDF(t), func(m *Model) { m.technique = "append" }, nil},
		{"payload too big to compress", "image", makePNG(t, 64, 64), func(m *Model) {
			m.payloadBytes = make([]byte, overCompressLimit)
			m.secure.compress = true
		}, payload.ErrOverCompressLimit},
		{"payload too long", "image", makePNG(t, 16, 16), func(m *Model) {
			m.payloadBytes = make([]byte, 200)
		}, errPayloadTooBig},
		{"payload too long for pdf metadata", "pdf", plainPDF(t), func(m *Model) {
			m.technique = "metadata"
			m.payloadBytes = make([]byte, 21<<20)
		}, errPayloadTooBig},
		{"no room for encryption", "qr", []byte("crypha"), encrypt, errNoRoomToEncrypt},
		{"qr text too long", "qr", bytes.Repeat([]byte("a"), 500), func(*Model) {}, errNoRoom},
		{"image too small", "image", makePNG(t, 1, 1), encrypt, errNoRoom},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := hideWizardAt(t, stageSave, tc.format, tc.cover)
			m.outPath.SetValue(filepath.Join(t.TempDir(), "stego"))
			tc.change(&m)
			m = settle(step(m, keyEnter()))
			if tc.want != nil && !strings.Contains(shown(m), report.Reason(tc.want)) {
				t.Errorf("the review step does not say %q:\n%s", report.Reason(tc.want), m.View())
			}
			m, _ = step(m, keyEnter())
			if blocked := m.stage == stageReview; blocked != (tc.want != nil) || !errors.Is(m.err, tc.want) {
				t.Errorf("enter leads to stage %v with %v, want %v", m.stage, m.err, tc.want)
			}
		})
	}
}

func TestPreviewShowsControlCharactersAsHex(t *testing.T) {
	const width = 60
	for _, text := range []string{"title \x1b]0;x\x07", "overwritten\rline", "\u009b2J"} {
		if preview := revealPreview([]byte(text), width); !strings.Contains(preview, "hex preview") {
			t.Errorf("preview of %q = %q, want hex", text, preview)
		}
	}
	if preview := revealPreview([]byte("two\nlines"), width); !strings.Contains(preview, "lines") {
		t.Errorf("preview of plain text = %q", preview)
	}
}
