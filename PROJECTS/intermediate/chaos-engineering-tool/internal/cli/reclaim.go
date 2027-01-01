/*
©AngelaMos | 2026
reclaim.go

The reclaim and reap commands, which revert faults that nobody reverted

reclaim goes through the journal once. reap stays and reverts each fault whose
lease runs out. It takes no lock, so it can run beside another khaos. --forget
settles a fault without undoing it and says what stays behind. warnLeftBehind
writes without color, because `khaos run` sends it to stderr and nothing takes
color out there.

Key exports:
  ErrIntervalNotPositive - returned for a reap interval of zero or less

Connects to:
  root.go - adds both commands
  reclaim.go (run) - Reclaim(), Forget() and SetAside() work on the journal
  leftbehind.go - LeftBehind() says what a forgotten fault leaves
  workspace.go - reverts expired faults when a command opens it exclusively
  inject.go, rangecmd.go, experiment.go - call warnLeftBehind()
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/run"
	"github.com/CarterPerez-dev/khaos/internal/theme"
	"github.com/CarterPerez-dev/khaos/internal/workspace"
)

const (
	flagExpiredOnly = "expired-only"
	flagForget      = "forget"
	flagInterval    = "interval"

	reclaimShort = "revert any fault left behind by a khaos that did not finish"
	reclaimLong  = `reclaim replays the write-ahead journal and reverts every fault that was never
reverted, whether khaos crashed, was killed outright, or lost its daemon.

Every revert is idempotent, so running this when nothing is outstanding is
safe and does nothing.

Without --expired-only this takes the exclusive lock, so it will refuse to run
while another khaos is holding a live fault rather than pull that fault out
from under it.

khaos will not start another fault while one is outstanding on this daemon. If
nothing is left to undo one on, because the database or the volume it changed
is gone for good, --forget settles that one WITHOUT undoing it and prints what
khaos leaves behind.

A journal line cut off by a crash or a full disk stops new faults as well,
because it may have been about one. Once no other fault is outstanding, reclaim
moves such lines to journal.jsonl.damaged, says so, and khaos works again.`

	reapShort = "watch the journal and revert faults as their leases expire"
	reapLong  = `reap is the dead man's switch. It reverts a fault once its lease expires, so a
fault outlives a dead khaos by at most the remaining lease rather than forever.

It runs until you stop it, and it only ever touches faults whose lease has
already expired, so it is safe to leave running beside an active khaos. You do
not need it for an ordinary ` + "`khaos inject`" + `, which reverts its own fault when
you stop it; reap is what covers the case where khaos never gets the chance.

A fault it cannot revert is reported and retried on the next tick rather than
stopping the watch, because one stuck record must never disable the switch for
every other fault on the machine.`

	expiredOnlyUsage = "only revert faults whose lease has already expired, and do not take the exclusive lock"
	forgetUsage      = "settle this mutation id without undoing its fault"
	intervalUsage    = "how often to check the journal for expired leases"

	defaultReapInterval = 5 * time.Second

	msgNothing   = "nothing outstanding"
	msgReclaimed = "reclaimed %d fault(s)"
	msgWatching  = "watching %s every %s, until you stop it"
	msgStopped   = "stopped watching, %d fault(s) reclaimed"
	msgDamaged   = "the journal has a damaged line; khaos acted on every record it could read, but cannot promise that is all of them"
	msgSetAside  = "nothing khaos can read is outstanding, so it moved what it cannot read to %s and will inject again. Look at your targets first: that line may have been about a fault that is still there"

	owedFormat    = "%s on %s (mutation %s): %v"
	msgForgetHint = "if nothing is left to undo one of these on, `khaos reclaim --forget <mutation>` settles it without undoing it"
	msgForgotten  = "forgot %s on %s (mutation %s). khaos did not undo it and will not try again"

	warnRevertedFormat  = "khaos reverted %s on %s, which an earlier run had left in place\n"
	warnDetailFormat    = "  %s\n"
	warnElsewhereFormat = "khaos still owes another Docker daemon (%s) the revert of %s on %s; point khaos at that daemon and run `khaos reclaim`\n"

	errIntervalUsage = "%w: %s"
)

var ErrIntervalNotPositive = errors.New(
	"the reap interval has to be longer than zero, or there is no tick to check the journal on",
)

func newReclaimCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reclaim",
		Short: reclaimShort,
		Long:  reclaimLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			expiredOnly, err := cmd.Flags().GetBool(flagExpiredOnly)
			if err != nil {
				return err
			}
			mutation, err := cmd.Flags().GetString(flagForget)
			if err != nil {
				return err
			}

			if cmd.Flags().Changed(flagForget) {
				return runForget(cmd.Context(), cmd.OutOrStdout(), mutation)
			}

			return runReclaim(cmd.Context(), cmd.OutOrStdout(), expiredOnly)
		},
	}

	cmd.Flags().Bool(flagExpiredOnly, false, expiredOnlyUsage)
	cmd.Flags().String(flagForget, "", forgetUsage)
	cmd.MarkFlagsMutuallyExclusive(flagExpiredOnly, flagForget)

	return cmd
}

func newReapCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reap",
		Short: reapShort,
		Long:  reapLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			interval, err := cmd.Flags().GetDuration(flagInterval)
			if err != nil {
				return err
			}
			return runReap(cmd.Context(), cmd.OutOrStdout(), interval)
		},
	}

	cmd.Flags().Duration(flagInterval, defaultReapInterval, intervalUsage)

	return cmd
}

func runReclaim(ctx context.Context, out io.Writer, expiredOnly bool) error {
	work, err := openFor(ctx, expiredOnly)
	if err != nil {
		return err
	}
	defer work.Close()

	fmt.Fprintln(out)
	sweep := run.Reclaim(
		ctx,
		work.Env(),
		work.Journal,
		time.Now().UTC(),
		expiredOnly,
	)
	sweep.Results = append(work.Reconciled.Reverted(), sweep.Results...)
	report(out, sweep)

	if len(sweep.Results) == 0 {
		note(out, msgNothing)
	}
	if sweep.Failed() {
		note(out, msgForgetHint)
	}
	damage := sweep.Damage
	if !expiredOnly && errors.Is(damage, journal.ErrDamaged) {
		aside, err := run.SetAside(ctx, work.Journal)
		if aside != "" {
			note(out, fmt.Sprintf(msgSetAside, aside))
		}
		damage = errors.Join(damage, err)
	}
	fmt.Fprintln(out)

	if sweep.Failed() {
		return run.ErrRevertFailed
	}

	return damage
}

func runForget(ctx context.Context, out io.Writer, mutation string) error {
	work, err := workspace.OpenExclusive(ctx)
	if err != nil {
		return err
	}
	defer work.Close()

	fmt.Fprintln(out)
	report(out, work.Reconciled)

	forgotten, err := run.Forget(ctx, work.Journal, mutation)
	if err != nil {
		return err
	}

	event(out, markOK, theme.StatusWarn, fmt.Sprintf(
		msgForgotten,
		forgotten.Kind,
		forgotten.TargetName,
		forgotten.MutationID,
	))
	if left := inject.LeftBehind(forgotten); left != "" {
		note(out, left)
	}
	fmt.Fprintln(out)

	return nil
}

func warnLeftBehind(out io.Writer, work *workspace.Workspace) {
	for _, reverted := range work.Reconciled.Reverted() {
		record := reverted.Record
		fmt.Fprintf(out, warnRevertedFormat, record.Kind, record.TargetName)
		if record.Detail != "" {
			fmt.Fprintf(out, warnDetailFormat, record.Detail)
		}
	}

	for _, record := range work.Elsewhere() {
		fmt.Fprintf(
			out,
			warnElsewhereFormat,
			journal.ShortDaemon(record.Daemon),
			record.Kind,
			record.TargetName,
		)
	}
}

func runReap(ctx context.Context, out io.Writer, interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf(errIntervalUsage, ErrIntervalNotPositive, interval)
	}

	work, err := workspace.OpenShared(ctx)
	if err != nil {
		return err
	}
	defer work.Close()

	fmt.Fprintln(out)
	note(out, fmt.Sprintf(msgWatching, work.Journal.Path(), interval))

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	reclaimed := 0
	failed := map[string]bool{}

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(out)
			note(out, fmt.Sprintf(msgStopped, reclaimed))
			fmt.Fprintln(out)
			return reapExit(work.Journal.Path(), failed, time.Now().UTC())
		case <-ticker.C:
			sweep := run.Reclaim(
				ctx,
				work.Env(),
				work.Journal,
				time.Now().UTC(),
				true,
			)
			report(out, sweep)
			reclaimed += sweep.Succeeded()
			for _, result := range sweep.Results {
				if result.Err != nil {
					failed[result.Record.MutationID] = true
				} else {
					delete(failed, result.Record.MutationID)
				}
			}
		}
	}
}

func reapExit(path string, failed map[string]bool, now time.Time) error {
	outstanding, damage := journal.Outstanding(path)
	for _, record := range outstanding {
		if failed[record.MutationID] || record.Expired(now) {
			return errors.Join(damage, run.ErrRevertFailed)
		}
	}
	return damage
}

func openFor(
	ctx context.Context,
	expiredOnly bool,
) (*workspace.Workspace, error) {
	if expiredOnly {
		return workspace.OpenShared(ctx)
	}
	return workspace.OpenExclusive(ctx)
}

func report(out io.Writer, sweep run.Sweep) {
	if sweep.Damage != nil {
		event(out, markError, theme.StatusError, msgDamaged)
	}

	for _, result := range sweep.Results {
		if result.Err != nil {
			event(
				out,
				markError,
				theme.StatusError,
				fmt.Sprintf(
					owedFormat,
					result.Record.Kind,
					result.Record.TargetName,
					result.Record.MutationID,
					result.Err,
				),
			)
			continue
		}
		event(
			out,
			markRevert,
			theme.StatusOK,
			fmt.Sprintf(
				leaseFormat,
				result.Record.Kind,
				result.Record.TargetName,
				result.Record.RunID,
				result.Record.LeaseID,
			),
		)
		remainder(out, result.Record)
	}

	if sweep.Succeeded() > 0 {
		note(out, fmt.Sprintf(msgReclaimed, sweep.Succeeded()))
	}
}
