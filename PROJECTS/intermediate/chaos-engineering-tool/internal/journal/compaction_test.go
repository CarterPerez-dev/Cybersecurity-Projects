/*
©AngelaMos | 2026
compaction_test.go

Test that a journal which is open for writing survives a compaction

Compact() replaces the file. A writer that kept the old one open would add its
lines to a file that nobody reads any more.

Tests:
  TestCompactionPreservesOpenWriters - A revert that is written after it counts

Connects to:
  journal.go - has Compact() and refresh(), the code under test
*/

package journal

import (
	"path/filepath"
	"testing"
)

func TestCompactionPreservesOpenWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	record := Record{MutationID: "active", Phase: PhaseApplied}
	if err := writer.Append(record); err != nil {
		t.Fatal(err)
	}
	if err := Compact(path); err != nil {
		t.Fatal(err)
	}
	record.Phase = PhaseReverted
	if err := writer.Append(record); err != nil {
		t.Fatal(err)
	}
	live, err := Outstanding(path)
	if err != nil || len(live) != 0 {
		t.Fatalf("reversion was lost after compaction: %v, %v", live, err)
	}
}
