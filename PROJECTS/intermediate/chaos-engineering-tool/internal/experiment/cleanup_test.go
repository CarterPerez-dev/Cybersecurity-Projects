/*
©AngelaMos | 2026
cleanup_test.go

Tests that a run reverts its fault even if it panics or is cancelled

Tests:
  A panic during a stage reverts the fault once and is not swallowed
  A rollback goes on after the run was cancelled, but not past its time limit
  A run that is cancelled while it confirms the fault ends as interrupted

Connects to:
  engine.go - has recoverFault() and rollback(), the code under test
  engine_test.go - has scriptedProbe, scriptedInjector and spec()
  clock_test.go - has the clock that skips the waiting
*/

package experiment

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

func TestEngineRevertsAfterPanicInFaultLifecycle(t *testing.T) {
	for _, stage := range []Stage{StageConfirm, StageObserve, StageRevert} {
		t.Run(string(stage), func(t *testing.T) {
			faulted, calls := false, 0
			injector := &scriptedInjector{faulted: &faulted}
			engine := new(skipClock).engine(injector)
			engine.Report = func(event Event) {
				if event.Stage == stage {
					panic("fault lifecycle failed")
				}
			}
			defer func() {
				if recover() == nil {
					t.Error("panic was swallowed")
				}
				if faulted || injector.reverts != 1 {
					t.Errorf(
						"faulted=%v, reverts=%d", faulted, injector.reverts,
					)
				}
			}()
			_, _ = engine.Run(context.Background(), spec(
				scriptedProbe{
					probe.Valid,
					probe.Accepted,
					probe.Accepted,
					&faulted,
					&calls,
				},
				scriptedProbe{
					probe.Invalid,
					probe.Rejected,
					probe.Rejected,
					&faulted,
					&calls,
				},
			))
		})
	}
}

type blockedRollback struct {
	scriptedInjector
}

func (b *blockedRollback) Revert(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRollbackDetachesCancellationButRetainsADeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		started := time.Now()
		err := Engine{Injector: &blockedRollback{}}.rollback(ctx)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("rollback error = %v", err)
		}
		if took := time.Since(started); took != rollbackFor {
			t.Fatalf("a rollback that hangs took %s of %s", took, rollbackFor)
		}
	})
}

type canceledConfirmation struct {
	scriptedInjector
	cancel context.CancelFunc
}

func (c *canceledConfirmation) Confirm(context.Context) (string, error) {
	c.cancel()
	return "", context.Canceled
}

func TestConfirmationCancellationRecordsInterruptedAndReverts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	faulted, calls := false, 0
	injector := &canceledConfirmation{
		scriptedInjector: scriptedInjector{faulted: &faulted}, cancel: cancel,
	}
	experiment := spec(
		scriptedProbe{
			probe.Valid, probe.Accepted, probe.Accepted, &faulted, &calls,
		},
		scriptedProbe{
			probe.Invalid, probe.Rejected, probe.Rejected, &faulted, &calls,
		},
	)
	result, err := new(skipClock).engine(injector).Run(ctx, experiment)
	if !errors.Is(err, context.Canceled) ||
		result.Verdict.Epistemic != Interrupted || faulted {
		t.Fatalf("canceled confirmation: %v, %+v", err, result.Verdict)
	}
}
