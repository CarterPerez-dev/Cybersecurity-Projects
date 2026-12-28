// ©AngelaMos | 2026
// reclaim.go

package run

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/lock"
)

// settleSuffix mirrors statedir.Paths.Settle.
const settleSuffix = ".settle"

const CleanupTimeout = 30 * time.Second

func holdSettle(ctx context.Context, path string) (func(), error) {
	bounded, cancel := context.WithTimeout(ctx, CleanupTimeout)
	defer cancel()
	held, err := lock.AcquireContext(bounded, path+settleSuffix)
	if err != nil {
		return nil, err
	}
	return func() { _ = held.Release() }, nil
}

func mutationPath(path, id string) string {
	return fmt.Sprintf("%s.%x.active", path, sha256.Sum256([]byte(id)))
}

// tidy lets go of what settled mutations leave in the state directory: the lock
// each was applied under and its lines in the journal. The caller holds the
// settle lock. A journal with a damaged line stays as it is, because that line
// may name a fault, and so does a lock that is held, because that application
// has yet to journal how it ended. No fault depends on this having worked, so
// it reports nothing.
func tidy(path string) {
	settled, err := journal.Settled(path)
	if err != nil || len(settled) == 0 {
		return
	}

	for _, id := range settled {
		_ = lock.Discard(mutationPath(path, id))
	}
	_ = journal.Compact(path)
}

// SetAside clears the journal of the lines nobody can read, once no fault that
// can be read is outstanding, and returns the file it kept them in. The caller
// holds the workspace to itself, or a fault could be on its way into the journal.
func SetAside(ctx context.Context, log *journal.Journal) (string, error) {
	release, err := holdSettle(ctx, log.Path())
	if err != nil {
		return "", err
	}
	defer release()
	defer tidy(log.Path())

	return journal.SetAside(log.Path())
}

type Reclaimed struct {
	Record journal.Record
	Err    error
}

var ErrOtherDaemon = errors.New(
	"that fault belongs to a different Docker daemon",
)

var ErrNotOutstanding = errors.New(
	"no outstanding fault has that mutation id",
)

const (
	errOtherDaemon    = "%w: it was applied on %s and khaos is attached to %s; point khaos at that daemon and reclaim there"
	errNotOutstanding = "%w: %q. outstanding: %s"

	nothingOutstanding = "nothing"

	detailForgotten = "the operator settled this fault and nobody undid it"
)

type Sweep struct {
	Results []Reclaimed
	Damage  error
}

func (s Sweep) Failed() bool {
	for _, result := range s.Results {
		if result.Err != nil {
			return true
		}
	}
	return false
}

func (s Sweep) Reverted() []Reclaimed {
	return slices.DeleteFunc(
		slices.Clone(s.Results),
		func(result Reclaimed) bool { return result.Err != nil },
	)
}

func (s Sweep) Succeeded() int {
	return len(s.Reverted())
}

func Reclaim(
	ctx context.Context,
	env inject.Env,
	log *journal.Journal,
	now time.Time,
	expiredOnly bool,
) Sweep {
	release, err := holdSettle(ctx, log.Path())
	if err != nil {
		return Sweep{Damage: err}
	}
	defer release()

	return reclaimWith(ctx, env, log, now, expiredOnly, inject.Lookup)
}

func reclaimWith(
	ctx context.Context,
	env inject.Env,
	log *journal.Journal,
	now time.Time,
	expiredOnly bool,
	lookup Registry,
) Sweep {
	defer tidy(log.Path())

	outstanding, damage := journal.Outstanding(log.Path())

	sweep := Sweep{
		Results: make([]Reclaimed, 0, len(outstanding)),
		Damage:  damage,
	}

	for i := len(outstanding) - 1; i >= 0; i-- {
		record := outstanding[i]

		if expiredOnly && !record.Expired(now) {
			continue
		}

		active, err := lock.Acquire(mutationPath(log.Path(), record.MutationID))
		if errors.Is(err, lock.ErrHeld) {
			continue
		}
		if err != nil {
			sweep.Results = append(
				sweep.Results, Reclaimed{Record: record, Err: err},
			)
			continue
		}
		_ = active.Release()

		// A fault on another daemon is left outstanding. Reverting it here
		// would not fail cleanly: the ID is NotFound on this daemon, which
		// khaos would read as the target being gone and write REVERTED.
		if mismatch := daemonMismatch(
			record,
			attachedDaemon(env),
		); mismatch != nil {
			sweep.Results = append(
				sweep.Results,
				Reclaimed{Record: record, Err: mismatch},
			)
			continue
		}

		cleanup, cancel := context.WithTimeout(ctx, CleanupTimeout)
		settled, err := revertWith(cleanup, env, log, record, lookup)
		cancel()
		sweep.Results = append(sweep.Results, Reclaimed{
			Record: settled,
			Err:    err,
		})
	}

	return sweep
}

func attachedDaemon(env inject.Env) string {
	if env.Docker == nil {
		return ""
	}
	return env.Docker.Daemon()
}

// daemonMismatch reports why this sweep must not touch a record. Unknown on
// either side gets the benefit of the doubt, or a record that does not name its
// daemon would be stranded.
func daemonMismatch(record journal.Record, here string) error {
	if here == "" || record.Daemon == "" {
		return nil
	}

	if record.Daemon == here {
		return nil
	}

	return fmt.Errorf(errOtherDaemon, ErrOtherDaemon,
		journal.ShortDaemon(record.Daemon), journal.ShortDaemon(here))
}

// Outstanding splits what the journal still owes by daemon. A fault on another
// one cannot be settled from here, and it says nothing about this one.
func Outstanding(
	env inject.Env,
	log *journal.Journal,
) (here, elsewhere []journal.Record, damage error) {
	live, damage := journal.Outstanding(log.Path())

	for _, record := range live {
		if daemonMismatch(record, attachedDaemon(env)) != nil {
			elsewhere = append(elsewhere, record)
			continue
		}
		here = append(here, record)
	}

	return here, elsewhere, damage
}

// Forget settles a record WITHOUT undoing its fault, and returns it as it
// stood. Only the operator can ask for it, because khaos cannot tell a target
// that is gone for good from one that will be back.
func Forget(
	ctx context.Context,
	log *journal.Journal,
	id string,
) (journal.Record, error) {
	release, err := holdSettle(ctx, log.Path())
	if err != nil {
		return journal.Record{}, err
	}
	defer release()
	defer tidy(log.Path())

	live, damage := journal.Outstanding(log.Path())
	known := make([]string, 0, len(live))

	for _, record := range live {
		if record.MutationID == id {
			settled := record
			settled.Phase = journal.PhaseReverted
			settled.Detail = detailForgotten
			settled.At = time.Now().UTC()

			return record, log.Append(settled)
		}
		known = append(known, record.MutationID)
	}

	if len(known) == 0 {
		known = []string{nothingOutstanding}
	}

	return journal.Record{}, errors.Join(damage, fmt.Errorf(
		errNotOutstanding,
		ErrNotOutstanding,
		id,
		strings.Join(known, ", "),
	))
}
