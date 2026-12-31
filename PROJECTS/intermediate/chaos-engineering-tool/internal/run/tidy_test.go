/*
©AngelaMos | 2026
tidy_test.go

Tests for what stays in the state directory once a fault is settled

Tests:
  A settled fault leaves neither a lock file nor a line in the journal
  A fault that is still owed keeps both
  One that is forgotten while it is being applied is owed again afterwards
  A journal with a damaged line still says how each fault was settled

Connects to:
  reclaim.go - has tidy() and Forget(), the code under test
  session.go - RevertAll() tidies up as well
  session_test.go, daemon_test.go - have fake and outstandingIn()
*/

package run

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

func lockFiles(t *testing.T, log *journal.Journal) []string {
	t.Helper()

	found, err := filepath.Glob(log.Path() + ".*.active")
	if err != nil {
		t.Fatal(err)
	}

	return found
}

func journaled(t *testing.T, log *journal.Journal) []journal.Record {
	t.Helper()

	records, err := journal.Replay(log.Path())
	if err != nil {
		t.Fatal(err)
	}

	return records
}

func TestNothingOfASettledFaultStaysInTheStateDirectory(t *testing.T) {
	registry := registryOf(map[string]inject.Mutator{fakeKind: &fake{}})

	for name, settle := range map[string]func(
		*testing.T, *Session, *journal.Journal,
	) error{
		"reverted by its own run": func(
			t *testing.T, session *Session, _ *journal.Journal,
		) error {
			return session.RevertAll(t.Context(), nil)
		},
		"reclaimed later": func(
			t *testing.T, _ *Session, log *journal.Journal,
		) error {
			return reclaimWith(
				t.Context(), inject.Env{}, log, time.Now(), false, registry,
			).Damage
		},
		"given up on by the operator": func(
			t *testing.T, _ *Session, log *journal.Journal,
		) error {
			_, err := Forget(
				t.Context(), log, outstandingIn(t, log)[0].MutationID,
			)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := tempJournal(t)

			for range 3 {
				session := newSessionWith(inject.Env{}, log, ttl, registry)
				if err := session.Inject(
					t.Context(), fakeKind, target(),
				); err != nil {
					t.Fatal(err)
				}
				if err := settle(t, session, log); err != nil {
					t.Fatal(err)
				}
			}

			if left := lockFiles(t, log); len(left) != 0 {
				t.Errorf("%d lock files are left", len(left))
			}
			if left := journaled(t, log); len(left) != 0 {
				t.Errorf("%d journal lines are left", len(left))
			}
		})
	}
}

func TestAFaultThatIsStillOwedKeepsItsRecordAndItsLock(t *testing.T) {
	log := tempJournal(t)
	owed := &fake{payload: []byte(`{"undo":"this"}`)}
	registry := registryOf(map[string]inject.Mutator{
		fakeKind: &fake{}, otherKind: owed,
	})

	elsewhere := newSessionWith(inject.Env{}, log, ttl, registry)
	if err := elsewhere.Inject(
		t.Context(), otherKind, target(),
	); err != nil {
		t.Fatal(err)
	}
	session := newSessionWith(inject.Env{}, log, ttl, registry)
	if err := session.Inject(t.Context(), fakeKind, target()); err != nil {
		t.Fatal(err)
	}
	if err := session.RevertAll(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	live := outstandingIn(t, log)
	if len(live) != 1 || live[0].Kind != otherKind ||
		string(live[0].Payload) != string(owed.payload) {
		t.Fatalf("outstanding: %+v", live)
	}
	if held := lockFiles(t, log); len(held) != 1 ||
		held[0] != mutationPath(log.Path(), live[0].MutationID) {
		t.Fatalf("lock files: %v", held)
	}
	if err := elsewhere.RevertAll(t.Context(), nil); err != nil ||
		owed.reverted != 1 {
		t.Fatalf("reverted %d times: %v", owed.reverted, err)
	}
}

func TestAFaultForgottenWhileItIsBeingAppliedIsStillOwed(t *testing.T) {
	log := tempJournal(t)
	mutator := &fake{
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	session := newSessionWith(inject.Env{}, log, ttl, registryOf(
		map[string]inject.Mutator{fakeKind: mutator},
	))

	done := make(chan error, 1)
	go func() { done <- session.Inject(t.Context(), fakeKind, target()) }()
	<-mutator.entered

	id := outstandingIn(t, log)[0].MutationID
	if _, err := Forget(t.Context(), log, id); err != nil {
		t.Fatal(err)
	}
	if held := lockFiles(t, log); len(held) != 1 {
		t.Errorf("the lock of an application in flight is gone: %v", held)
	}

	close(mutator.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if live := outstandingIn(t, log); len(live) != 1 {
		t.Fatalf("the fault landed and nobody owes its revert: %v", live)
	}
}

func TestAJournalWithADamagedLineKeepsHowItsFaultsWereSettled(t *testing.T) {
	const torn = `{"mutation_id":"m1","phase":"app`

	for name, each := range map[string]struct {
		settle func(*testing.T, *Session, *journal.Journal) error
		detail string
	}{
		"reverted by its own run": {
			settle: func(
				t *testing.T, session *Session, _ *journal.Journal,
			) error {
				return session.RevertAll(t.Context(), nil)
			},
		},
		"given up on by the operator": {
			settle: func(
				t *testing.T, _ *Session, log *journal.Journal,
			) error {
				live, _ := journal.Outstanding(log.Path())
				_, err := Forget(t.Context(), log, live[0].MutationID)
				return err
			},
			detail: detailForgotten,
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := tempJournal(t)
			session := newSessionWith(inject.Env{}, log, ttl, registryOf(
				map[string]inject.Mutator{fakeKind: &fake{}},
			))
			if err := session.Inject(
				t.Context(), fakeKind, target(),
			); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(log.Path())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(
				log.Path(), append(before, torn+"\n"...), 0o600,
			); err != nil {
				t.Fatal(err)
			}

			if err := each.settle(t, session, log); err != nil {
				t.Fatal(err)
			}
			records, err := journal.Replay(log.Path())
			if !errors.Is(err, journal.ErrDamaged) {
				t.Fatalf("the line that may name a fault is gone: %v", err)
			}
			if last := records[len(records)-1]; last.Outstanding() ||
				last.Detail != each.detail {
				t.Fatalf(
					"%s: %q, want %q",
					last.Phase,
					last.Detail,
					each.detail,
				)
			}
		})
	}
}
