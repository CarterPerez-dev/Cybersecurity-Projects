/*
©AngelaMos | 2026
baseline_test.go

Tests for saving, loading and comparing baselines

Text that is not valid UTF-8 comes back from the JSON file changed, and a diff
must not take that for a new finding.

Tests:
  A saved baseline loads with its hostname and its finding
  A baseline without findings holds an empty list, not null
  Only findings that the baseline lacks are new
  Saved findings are known again, whatever bytes they hold
  A second finding in a known file is new, another severity is not

Connects to:
  baseline.go - the code under test
*/

package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test-baseline.json")

	findings := []types.Finding{
		{
			Scanner:  "cron",
			Severity: types.SeverityHigh,
			Title:    "test finding",
			Path:     "/etc/cron.d/malicious",
			Evidence: "curl | bash",
			MITRE:    "T1053.003",
		},
	}

	if err := Save(path, findings, "test-host"); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("baseline file not created: %v", err)
	}

	snap, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if snap.Hostname != "test-host" {
		t.Errorf(
			"hostname = %q, want %q",
			snap.Hostname, "test-host",
		)
	}

	if len(snap.Findings) != 1 {
		t.Fatalf(
			"findings count = %d, want 1",
			len(snap.Findings),
		)
	}

	if snap.Findings[0].Title != "test finding" {
		t.Errorf(
			"finding title = %q, want %q",
			snap.Findings[0].Title, "test finding",
		)
	}
}

func TestSave_NoFindingsIsAnEmptyList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := Save(path, nil, "test-host"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"findings": []`) {
		t.Errorf("findings is not an empty list:\n%s", data)
	}
}

func TestDiff(t *testing.T) {
	baselineFindings := []types.Finding{
		{
			Scanner: "cron",
			Title:   "known finding",
			Path:    "/etc/cron.d/legit",
		},
		{
			Scanner: "systemd",
			Title:   "known service",
			Path:    "/etc/systemd/system/app.service",
		},
	}

	snap := Snapshot{
		Version:  "1.0.0",
		Findings: baselineFindings,
	}

	current := []types.Finding{
		{
			Scanner: "cron",
			Title:   "known finding",
			Path:    "/etc/cron.d/legit",
		},
		{
			Scanner: "systemd",
			Title:   "known service",
			Path:    "/etc/systemd/system/app.service",
		},
		{
			Scanner: "cron",
			Title:   "new malicious entry",
			Path:    "/etc/cron.d/backdoor",
		},
	}

	newFindings := Diff(snap, current)
	if len(newFindings) != 1 {
		t.Fatalf(
			"diff count = %d, want 1",
			len(newFindings),
		)
	}

	if newFindings[0].Title != "new malicious entry" {
		t.Errorf(
			"new finding title = %q, want %q",
			newFindings[0].Title, "new malicious entry",
		)
	}
}

func TestDiff_KnowsSavedFindingsInAnyEncoding(t *testing.T) {
	var findings []types.Finding
	for _, text := range []string{
		"b\xfccher.tar",
		"\xff\xfe\x00c\x00u\x00r\x00l",
		"cut off \xe2\x82",
		"half of a pair \xed\xa0\x80",
		"replaced \ufffd",
		"<b> & \u2028 \x1b[J",
	} {
		findings = append(
			findings,
			types.Finding{Path: "/etc/cron.d/job", Evidence: text},
			types.Finding{Path: "/etc/cron.d/" + text},
		)
	}

	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := Save(path, findings, "test-host"); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := Diff(snap, findings); len(got) != 0 {
		t.Errorf("saved findings count as new: %q", got)
	}

	added := types.Finding{
		Path: "/etc/cron.d/job", Evidence: "b\xfccher.zip",
	}
	got := Diff(snap, append(findings, added))
	if len(got) != 1 || got[0] != added {
		t.Errorf("diff = %q, want only %q", got, added)
	}
}

func TestDiff_SecondFindingInAKnownFile(t *testing.T) {
	known := types.Finding{
		Scanner:  "cron",
		Severity: types.SeverityMedium,
		Title:    "Suspicious cron entry: network tool invocation",
		Path:     "/etc/cron.d/app",
		Evidence: "* * * * * root curl http://health.example.com",
	}
	added := known
	added.Evidence = "* * * * * root curl http://c2.example.com"
	rescored := known
	rescored.Severity = types.SeverityHigh

	got := Diff(
		Snapshot{Findings: []types.Finding{known}},
		[]types.Finding{rescored, added},
	)
	if len(got) != 1 || got[0] != added {
		t.Errorf("diff = %+v, want only %+v", got, added)
	}
}

func TestSaveKeepsTheSnapshotOpenReadersStartedWith(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := Save(path, nil, "first"); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := Save(path, nil, "second"); err != nil {
		t.Fatal(err)
	}
	var original Snapshot
	if err := json.NewDecoder(reader).Decode(&original); err != nil {
		t.Fatal(err)
	}
	current, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if original.Hostname != "first" || current.Hostname != "second" {
		t.Errorf("open reader saw %q, new reader saw %q", original.Hostname, current.Hostname)
	}
}

func TestSaveDoesNotReplaceASymbolicLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "target"), path); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, nil, "new"); err == nil {
		t.Fatal("saved over a symbolic link")
	}
	if _, err := os.Readlink(path); err != nil {
		t.Fatal(err)
	}
}
