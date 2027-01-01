/*
©AngelaMos | 2026
injector.go

Lets the experiment engine apply faults without knowing about Docker

Inject() looks the target up by its name, and refuses it if another container
has taken over the name since the run began. Confirm() reads every fault back,
since a request that was accepted does not prove that anything happened.
Restart() takes the container of the first fault, which was checked before.

Key exports:
  Injector - Has the methods that the engine calls, and does them with a Session
  Resolver - Finds and checks the target, as Accept() of the Docker client does

Connects to:
  engine.go - has the interface, and calls it during a run
  session.go - does the work
  experiment.go (cli) - creates it in wire(), with the ID of the target
*/

package run

import (
	"context"
	"errors"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
)

var ErrNothingApplied = errors.New(
	"khaos was asked to restart the target before any fault had been applied, so there is no container it can be sure was meant",
)

type Resolver interface {
	Accept(
		ctx context.Context,
		name string,
		filter dockerx.Filter,
		guard dockerx.Guard,
	) (dockerx.Target, error)
}

type Injector struct {
	Session  *Session
	Resolver Resolver
	Filter   dockerx.Filter
	Guard    dockerx.Guard
	Progress Progress

	applied []appliedFault
}

type appliedFault struct {
	kind   string
	target dockerx.Target
}

func (i *Injector) Inject(ctx context.Context, kind, target string) error {
	guard := i.Guard

	planned, err := i.Resolver.Accept(ctx, target, i.Filter, guard)
	if err != nil {
		return err
	}

	guard.ExpectedID = planned.ID

	confirmed, err := i.Resolver.Accept(ctx, target, i.Filter, guard)
	if err != nil {
		return err
	}

	if err := i.Session.Inject(ctx, kind, confirmed); err != nil {
		return err
	}

	i.applied = append(i.applied, appliedFault{kind: kind, target: confirmed})

	return nil
}

func (i *Injector) Confirm(ctx context.Context) (string, error) {
	first := ""

	for _, fault := range i.applied {
		method, err := i.Session.Confirm(ctx, fault.kind, fault.target)
		if err != nil {
			return "", err
		}
		if method == "" {
			return "", nil
		}
		if first == "" {
			first = method
		}
	}

	return first, nil
}

func (i *Injector) Revert(ctx context.Context) error {
	return i.Session.RevertFaults(ctx, i.Progress)
}

func (i *Injector) Restart(ctx context.Context) error {
	if len(i.applied) == 0 {
		return ErrNothingApplied
	}

	return i.Session.Restart(ctx, i.applied[0].target)
}
