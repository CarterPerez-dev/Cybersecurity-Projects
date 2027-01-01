/*
©AngelaMos | 2026
baseline.go

Baseline snapshot save, load, and diff operations

Saves the current scan findings as a JSON snapshot file, where no
findings are an empty list and not null. On subsequent runs, loads the
baseline and computes a diff showing only new findings that were not
present in the clean snapshot. This reduces noise on systems with many
legitimate persistence entries.

Paths and evidence can hold any bytes, and JSON can only store valid
UTF-8. encoding/json writes U+FFFD in place of each byte it cannot
store, so a finding is compared in that form. A conversion to runes and
back gives the same result. strings.ToValidUTF8 does not, because it
replaces neighboring bytes together.
*/

package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

type Snapshot struct {
	Version  string          `json:"version"`
	Hostname string          `json:"hostname"`
	Findings []types.Finding `json:"findings"`
}

func Save(
	path string, findings []types.Finding, hostname string,
) error {
	if findings == nil {
		findings = []types.Finding{}
	}

	snap := Snapshot{
		Version:  types.Version,
		Hostname: hostname,
		Findings: findings,
	}

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling baseline: %w", err)
	}

	if err := replaceSnapshot(path, data); err != nil {
		return fmt.Errorf("writing baseline %s: %w", path, err)
	}

	return nil
}

func replaceSnapshot(path string, data []byte) error {
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file")
	}

	file, err := os.CreateTemp(filepath.Dir(path), ".sentinel-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())

	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func Load(path string) (Snapshot, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return Snapshot{}, fmt.Errorf(
			"reading baseline: %w", err,
		)
	}

	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return Snapshot{}, fmt.Errorf(
			"parsing baseline: %w", err,
		)
	}
	return snap, nil
}

func Diff(
	baseline Snapshot, current []types.Finding,
) []types.Finding {
	known := make(map[findingKey]bool, len(baseline.Findings))
	for _, f := range baseline.Findings {
		known[keyOf(f)] = true
	}

	var newFindings []types.Finding
	for _, f := range current {
		if !known[keyOf(f)] {
			newFindings = append(newFindings, f)
		}
	}
	return newFindings
}

type findingKey struct {
	scanner  string
	path     string
	title    string
	evidence string
}

func keyOf(f types.Finding) findingKey {
	return findingKey{
		scanner:  f.Scanner,
		path:     asStored(f.Path),
		title:    f.Title,
		evidence: asStored(f.Evidence),
	}
}

func asStored(text string) string {
	return string([]rune(text))
}
