/*
©AngelaMos | 2026
workspace.go

Opens the state directory, the journal and Docker for one khaos command

OpenExclusive takes the instance lock and reverts every fault whose lease has
expired. OpenShared does neither, so reap can run beside a live fault.
RequireClean refuses a new fault while the journal is damaged or this Docker
daemon still needs a revert. Elsewhere lists what other daemons still need.

Key exports:
  Workspace - The Docker client, the journal, the paths and what was reverted
  OpenExclusive, OpenShared - Open one, and Close() gives everything back

Connects to:
  experiment.go (cli), inject.go (cli), reclaim.go (cli), rangecmd.go - open one
  reclaim.go (run) - Reclaim() reverts, and Outstanding() lists what is left
  lock_unix.go, journal.go, statedir.go, client.go (dockerx) - what it opens
*/

package workspace

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/lock"
	"github.com/CarterPerez-dev/khaos/internal/run"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
)

const (
	errDockerHint  = "%w (run `khaos doctor` for the fix)"
	errOutstanding = "%s on %s is still outstanding: %s. If nothing is left to undo it on, `khaos reclaim --forget %s` settles it without undoing it"

	neverTried = "no attempt to revert it is recorded"
)

type Workspace struct {
	Reconciled run.Sweep

	Docker  *dockerx.Client
	Journal *journal.Journal
	Paths   statedir.Paths

	held *lock.Lock
}

func OpenExclusive(ctx context.Context) (*Workspace, error) {
	return open(ctx, true)
}

func OpenShared(ctx context.Context) (*Workspace, error) {
	return open(ctx, false)
}

func open(ctx context.Context, exclusive bool) (*Workspace, error) {
	paths, err := statedir.Default()
	if err != nil {
		return nil, err
	}

	var held *lock.Lock
	if exclusive {
		if held, err = lock.Acquire(paths.Lock()); err != nil {
			return nil, err
		}
	}

	log, err := journal.Open(paths.Journal())
	if err != nil {
		release(held)
		return nil, err
	}

	client, err := dockerx.Open(ctx)
	if err != nil {
		_ = log.Close()
		release(held)
		return nil, fmt.Errorf(errDockerHint, err)
	}

	work := &Workspace{Docker: client, Journal: log, Paths: paths, held: held}

	if exclusive {
		work.Reconciled = run.Reclaim(
			ctx,
			work.Env(),
			log,
			time.Now().UTC(),
			true,
		)
	}

	return work, nil
}

func (w *Workspace) Env() inject.Env {
	return inject.Env{Docker: w.Docker}
}

func (w *Workspace) RequireClean() error {
	if w.Reconciled.Damage != nil {
		return errors.Join(run.ErrRevertFailed, w.Reconciled.Damage)
	}

	here, _, damage := run.Outstanding(w.Env(), w.Journal)
	if damage != nil {
		return errors.Join(run.ErrRevertFailed, damage)
	}
	if len(here) == 0 {
		return nil
	}

	failures := []error{run.ErrRevertFailed}
	for _, record := range here {
		failures = append(failures, fmt.Errorf(
			errOutstanding,
			record.Kind,
			record.TargetName,
			cmp.Or(record.Detail, neverTried),
			record.MutationID,
		))
	}

	return errors.Join(failures...)
}

func (w *Workspace) Elsewhere() []journal.Record {
	_, elsewhere, _ := run.Outstanding(w.Env(), w.Journal)

	return elsewhere
}

func (w *Workspace) Close() {
	_ = w.Docker.Close()
	_ = w.Journal.Close()
	release(w.held)
}

func release(held *lock.Lock) {
	if held != nil {
		_ = held.Release()
	}
}
