/*
©AngelaMos | 2026
reclaim_test.go

Tests for telling Docker daemons apart, and for the lock around the journal

holdSettle() gives up after 30 seconds, but no test waits for that.

Tests:
  A fault of another daemon is refused, and the error names both daemons
  It is not refused if one of the two is unknown
  holdSettle() waits for a lock that somebody else has, and then takes it

Connects to:
  reclaim.go - has daemonMismatch() and holdSettle(), the code under test
  lock_unix.go - takes the lock that the last test waits for
*/

package run

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/lock"
)

func TestASweepWillNotSettleAFaultFromAnotherDaemon(t *testing.T) {
	cases := []struct {
		name     string
		recorded string
		here     string
		refuse   bool
	}{
		{"same daemon", "daemon-a", "daemon-a", false},
		{"a different daemon", "daemon-a", "daemon-b", true},
		{"the record predates the field", "", "daemon-b", false},
		{"the daemon would not identify itself", "daemon-a", "", false},
		{"neither is known", "", "", false},
	}

	refusals := 0

	for _, each := range cases {
		t.Run(each.name, func(t *testing.T) {
			err := daemonMismatch(
				journal.Record{Daemon: each.recorded, TargetID: "abc"},
				each.here,
			)

			if (err != nil) != each.refuse {
				t.Fatalf("recorded=%q here=%q refused=%v, want %v (%v)",
					each.recorded, each.here, err != nil, each.refuse, err)
			}

			if !each.refuse {
				return
			}

			refusals++

			if !errors.Is(err, ErrOtherDaemon) {
				t.Fatalf("the refusal is not ErrOtherDaemon: %v", err)
			}

			for _, want := range []string{each.recorded, each.here} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("the refusal does not name %q: %v", want, err)
				}
			}
		})
	}

	if refusals == 0 {
		t.Fatal(
			"no case refused, so this table cannot detect a check that always allows",
		)
	}
}

func TestTheSettleLockIsWaitedForRatherThanWalkedPast(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")

	held, err := lock.Acquire(path + settleSuffix)
	if err != nil {
		t.Fatalf("seed the contention: %v", err)
	}

	entered := make(chan time.Time, 1)

	go func() {
		release, err := holdSettle(context.Background(), path)
		if err != nil {
			return
		}
		entered <- time.Now()
		release()
	}()

	select {
	case at := <-entered:
		t.Fatalf(
			"holdSettle returned at %s with the lock still held by someone else, so the critical section is not serialised",
			at.Format(time.RFC3339Nano),
		)
	case <-time.After(600 * time.Millisecond):
	}

	if err := held.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("holdSettle never acquired the lock after it was released")
	}
}
