// ©AngelaMos | 2026
// history_test.go

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/record"
)

// A run that is killed while it saves leaves its events and no record, and a
// directory somebody names can hold more than runs.
func TestARunThatCannotBeReadHidesNoOtherRun(t *testing.T) {
	result, definition := emitted(t)
	save := func(t *testing.T, dir, id string) {
		t.Helper()

		result.RunID = id
		if _, err := record.Write(
			filepath.Join(dir, id),
			record.Of("test", result, definition, 0, ""), nil,
		); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(file string) func(*testing.T, string) {
		return func(t *testing.T, run string) {
			t.Helper()
			if err := os.Remove(filepath.Join(run, file)); err != nil {
				t.Fatal(err)
			}
		}
	}

	for name, each := range map[string]struct {
		spoil    func(t *testing.T, run string)
		reported bool
	}{
		"it has no record":             {remove(record.RecordFile), true},
		"the events it names are gone": {remove(record.EventsFile), true},
		"it is a directory without one": {func(t *testing.T, run string) {
			t.Helper()
			remove(record.RecordFile)(t, run)
			remove(record.EventsFile)(t, run)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, id := range []string{"AAA", "BBB", "CCC"} {
				save(t, dir, id)
			}
			each.spoil(t, filepath.Join(dir, "BBB"))

			var listed, reported strings.Builder
			root := NewRoot()
			root.SetArgs([]string{"runs", dir})
			root.SetOut(&listed)
			root.SetErr(&reported)
			err := root.ExecuteContext(t.Context())

			for _, id := range []string{"AAA", "CCC"} {
				if !strings.Contains(listed.String(), id) {
					t.Errorf("%s is missing from:\n%s", id, listed.String())
				}
			}
			if named := strings.Contains(
				reported.String(), filepath.Join(dir, "BBB"),
			); named != each.reported || (err != nil) != each.reported {
				t.Errorf(
					"reported: %v, want %v (%v)\n%s",
					named, each.reported, err, reported.String(),
				)
			}
		})
	}
}
