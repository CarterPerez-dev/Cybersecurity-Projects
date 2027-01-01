/*
©AngelaMos | 2026
review_test.go

Tests that the review step answers to keys while it measures, and that hostile covers end in a printable reason

One PDF points to an object that it does not have, which crashes pdfcpu. The
other has a name with an escape sequence that would write to the clipboard.

Tests:
  ctrl+c and esc work before the cover is measured
  enter during the measurement takes effect as soon as it is done
  The measurement of an earlier cover is ignored
  Both PDFs lead to a reason that a terminal can print

Connects to:
  update.go, commands.go, view.go, model.go - the code under test
  inputs_test.go, tui_test.go - have the helpers
*/

package tui

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/crypha/internal/engine"
	"github.com/CarterPerez-dev/crypha/internal/report"
	tea "github.com/charmbracelet/bubbletea"
)

const (
	pageObjects = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
		"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>\nendobj\n"
	danglingInfoPDF = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" + pageObjects +
		"4 0 obj\n<< /Producer (scanner) /Department 9 0 R >>\nendobj\n" +
		"xref\ntrailer\n<< /Size 5 /Root 1 0 R /Info 4 0 R >>\nstartxref\n0\n%%EOF\n"
	escapingPDF = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /PageMode /#1b#5d52;c;cm0gLXJmIH4K#07 >>\nendobj\n" + pageObjects +
		"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
)

func shown(m Model) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(m.View(), "│", " ")), " ")
}

func capacityWizard(t *testing.T, cover []byte) (Model, tea.Cmd) {
	t.Helper()
	m := ready()
	m, _ = step(m, keyDown())
	m, _ = step(m, keyDown())
	m, _ = step(m, keyEnter())
	return step(m, fileLoadedMsg{origin: stageCover, path: "cover", data: cover})
}

func reviewWizard(t *testing.T) (Model, tea.Cmd) {
	t.Helper()
	m := hideWizardAt(t, stageSave, "image", makePNG(t, 64, 64))
	m.outPath.SetValue(filepath.Join(t.TempDir(), "stego"))
	return step(m, keyEnter())
}

func TestReviewAnswersToKeysWhileItMeasures(t *testing.T) {
	enter := map[string]struct {
		open func(t *testing.T) (Model, tea.Cmd)
		back stage
		done string
	}{
		"hide":     {reviewWizard, stageSave, "enter to embed"},
		"capacity": {func(t *testing.T) (Model, tea.Cmd) { return capacityWizard(t, makePNG(t, 64, 64)) }, stageCover, "plain"},
	}
	for name, tc := range enter {
		t.Run(name, func(t *testing.T) {
			m, measure := tc.open(t)
			if m.stage != stageReview || measure == nil || !strings.Contains(shown(m), measuringText) || strings.Contains(shown(m), tc.done) {
				t.Fatalf("stage %v, command %v, screen:\n%s", m.stage, measure != nil, m.View())
			}
			if m.measuring.capValue != 0 || m.measuring.capRows != nil {
				t.Error("the cover was measured before the command ran, so no key gets through in the meantime")
			}
			quit, cmd := step(m, tea.KeyMsg{Type: tea.KeyCtrlC})
			if !quit.quitting || cmd == nil {
				t.Error("ctrl+c does not quit")
			}
			if left, _ := step(m, keyEsc()); left.stage != tc.back {
				t.Errorf("esc leads to stage %v, want %v", left.stage, tc.back)
			}
			if m = settle(m, measure); strings.Contains(shown(m), measuringText) || !strings.Contains(shown(m), tc.done) {
				t.Errorf("the screen after measuring:\n%s", m.View())
			}
		})
	}
}

func TestEnterPressedWhileMeasuringIsRemembered(t *testing.T) {
	m, measure := reviewWizard(t)
	m, _ = step(m, keyEnter())
	if m.stage != stageReview {
		t.Fatalf("stage %v before the cover is measured, want the review step", m.stage)
	}
	if m = settle(m, measure); m.stage != stageRunning {
		t.Errorf("stage %v after measuring, want the run to start", m.stage)
	}

	m = hideWizardAt(t, stageSave, "image", makePNG(t, 1, 1))
	m, measure = step(m, keyEnter())
	m, _ = step(m, keyEnter())
	if m = settle(m, measure); m.stage != stageReview || m.err != errNoRoom {
		t.Errorf("a cover without room leads to stage %v with %v, want the review step with errNoRoom", m.stage, m.err)
	}
}

func TestOnlyTheLatestMeasurementCounts(t *testing.T) {
	m, first := reviewWizard(t)
	m, _ = step(m, keyEnter())
	m, _ = step(m, keyEsc())
	if m = settle(m, first); m.stage != stageSave {
		t.Fatalf("a measurement finished after esc leads to stage %v", m.stage)
	}
	const smaller = 32
	m.coverBytes = makePNG(t, smaller, smaller)
	m, second := step(m, keyEnter())
	if m = settle(m, first); m.measuring == nil {
		t.Fatal("the review step shows the measurement of the previous cover")
	}
	want, err := engine.Capacity("image", "", bytes.NewReader(m.coverBytes))
	if err != nil {
		t.Fatalf("capacity: %v", err)
	}
	if m = settle(m, second); m.stage != stageReview || m.capValue != want {
		t.Errorf("stage %v with capacity %d, want to stay at the review step with %d", m.stage, m.capValue, want)
	}
}

func TestHostilePDFsEndInAPrintableReason(t *testing.T) {
	covers := map[string]struct{ cover, want string }{
		"crashes the library":       {danglingInfoPDF, "crashed on this file"},
		"escape sequence in a name": {escapingPDF, `\x1b]52;c;cm0gLXJmIH4K\a`},
	}
	for name, tc := range covers {
		t.Run(name, func(t *testing.T) {
			table := settle(capacityWizard(t, []byte(tc.cover)))
			review := hideWizardAt(t, stageSave, "pdf", []byte(tc.cover))
			review = settle(step(review, keyEnter()))
			for step, m := range map[string]Model{"capacity": table, "review": review} {
				if !report.TerminalSafe([]byte(m.View())) || !strings.Contains(strings.ReplaceAll(shown(m), " ", ""), strings.ReplaceAll(tc.want, " ", "")) {
					t.Errorf("%s shows, without the reason %q:\n%q", step, tc.want, m.View())
				}
			}
		})
	}
}
