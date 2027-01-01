/*
©AngelaMos | 2026
session.go

Applies the faults of one run, renews their lease and reverts them

Each fault is in the journal before it is applied, so a khaos that is killed
leaves none behind unrecorded. A lock for each fault keeps `khaos reap` away
while it is applied or reverted. Renew() drops what somebody else has reverted.
If a container is gone, only the faults that were in it count as reverted.
When faults fail to revert, revert() adds the first error to ErrRevertFailed
only as text (%v), because khaos would otherwise report a cancellation in it as
an interrupted run. Callers can still match an error from holdSettle().

Key exports:
  Session, NewSession - One run, with its lease and the faults that it holds
  ErrRevertFailed, ErrFaultsTakenAway - A fault may be left, or all were taken

Connects to:
  registry.go, journal.go - apply and revert a fault, and keep a record of it
  injector.go, reclaim.go - run it for the engine, and revert what it leaves
  inject.go (cli), experiment.go (cli) - create it for a run
*/

package run

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/lease"
	"github.com/CarterPerez-dev/khaos/internal/lock"
)

const (
	errPlan   = "plan %s for %s: %w"
	errApply  = "apply %s to %s: %w"
	errRevert = "revert %s on %s: %w"

	detailTargetGone = "the container no longer exists, so the fault went with it"
	detailTakenAway  = "another process reverted this fault before this run finished with it"
	detailSep        = "; "
)

var ErrFaultsTakenAway = errors.New(
	"every fault this run was holding was reverted by something else, so the run no longer controls what it is measuring",
)

var ErrRevertFailed = errors.New(
	"one or more faults could not be reverted; run `khaos reclaim` once the cause is fixed",
)

var ErrNoDaemon = errors.New(
	"this run holds no Docker client, so khaos cannot restart the target",
)

type Progress func(record journal.Record, err error)

type Registry func(kind string) (inject.Mutator, error)

type Session struct {
	env    inject.Env
	log    *journal.Journal
	lease  *lease.Lease
	runID  string
	lookup Registry

	mu        sync.Mutex
	mutations []journal.Record
}

func NewSession(
	env inject.Env,
	log *journal.Journal,
	ttl time.Duration,
) *Session {
	return newSessionWith(env, log, ttl, inject.Lookup)
}

func newSessionWith(
	env inject.Env,
	log *journal.Journal,
	ttl time.Duration,
	lookup Registry,
) *Session {
	return &Session{
		env:    env,
		log:    log,
		lease:  lease.New(ttl),
		runID:  journal.NewID(),
		lookup: lookup,
	}
}

func (s *Session) daemon() string {
	if s.env.Docker == nil {
		return ""
	}
	return s.env.Docker.Daemon()
}

func (s *Session) RunID() string {
	return s.runID
}

func (s *Session) Lease() *lease.Lease {
	return s.lease
}

func (s *Session) Configure(env inject.Env) {
	s.env = env
}

func (s *Session) Inject(
	ctx context.Context,
	kind string,
	target dockerx.Target,
) error {
	mutator, err := s.lookup(kind)
	if err != nil {
		return err
	}

	payload, err := mutator.Plan(ctx, s.env, target)
	if err != nil {
		return fmt.Errorf(errPlan, kind, target.Name, err)
	}

	record := journal.Record{
		MutationID: journal.NewID(),
		RunID:      s.runID,
		LeaseID:    s.lease.ID(),
		Kind:       kind,
		Daemon:     s.daemon(),
		TargetID:   target.ID,
		TargetName: target.Name,
		Payload:    payload,
		Phase:      journal.PhasePending,
		ExpiresAt:  s.lease.ExpiresAt(),
	}

	active, err := lock.Acquire(mutationPath(s.log.Path(), record.MutationID))
	if err != nil {
		return err
	}
	defer func() { _ = active.Release() }()

	if err := s.persist(record); err != nil {
		return err
	}

	applyErr := mutator.Apply(ctx, s.env, target, payload)
	record.At = time.Now().UTC()

	if applyErr != nil {
		record.Phase = journal.PhaseFailed
		record.Detail = applyErr.Error()
		if err := s.persist(record); err != nil {
			return err
		}
		return fmt.Errorf(errApply, kind, target.Name, applyErr)
	}

	record.Phase = journal.PhaseApplied
	return s.persist(record)
}

func (s *Session) persist(record journal.Record) error {
	release, err := holdSettle(context.Background(), s.log.Path())
	if err != nil {
		return err
	}
	defer release()
	record.ExpiresAt = s.lease.ExpiresAt()
	s.remember(record)
	return s.log.Append(record)
}

func (s *Session) Renew() error {
	release, err := holdSettle(context.Background(), s.log.Path())
	if err != nil {
		return err
	}
	defer release()

	live, err := journal.Outstanding(s.log.Path())
	if err != nil {
		return err
	}

	stillOutstanding := make(map[string]bool, len(live))
	for _, record := range live {
		stillOutstanding[record.MutationID] = true
	}

	expiry := s.lease.Renew()

	records, dropped := s.renewable(expiry, stillOutstanding)
	for _, record := range records {
		if err := s.log.Append(record); err != nil {
			return err
		}
	}

	if dropped > 0 && len(records) == 0 {
		return ErrFaultsTakenAway
	}

	return nil
}

func (s *Session) RevertAll(ctx context.Context, progress Progress) error {
	return s.revert(ctx, progress, true)
}

func (s *Session) RevertFaults(ctx context.Context, progress Progress) error {
	return s.revert(ctx, progress, false)
}

func (s *Session) revert(
	ctx context.Context,
	progress Progress,
	final bool,
) error {
	release, err := holdSettle(ctx, s.log.Path())
	if err != nil {
		return errors.Join(ErrRevertFailed, err)
	}
	defer release()
	defer tidy(s.log.Path())
	var firstErr error

	for _, record := range s.outstanding() {
		if !final && record.Kind == inject.KindCredentialTier {
			continue
		}
		settled, err := s.revertReady(ctx, record)
		s.settle(record.MutationID, err)

		if progress != nil {
			progress(settled, err)
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if firstErr != nil {
		//nolint:errorlint // %v is deliberate
		return fmt.Errorf("%w: %v", ErrRevertFailed, firstErr)
	}

	return nil
}

func (s *Session) revertReady(
	ctx context.Context,
	record journal.Record,
) (journal.Record, error) {
	active, err := lock.Acquire(mutationPath(s.log.Path(), record.MutationID))
	if err != nil {
		return record, err
	}
	defer func() { _ = active.Release() }()
	cleanup, cancel := context.WithTimeout(ctx, CleanupTimeout)
	defer cancel()
	return revertWith(cleanup, s.env, s.log, record, s.lookup)
}

func (s *Session) settle(mutationID string, failure error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.mutations {
		if s.mutations[i].MutationID != mutationID {
			continue
		}
		if failure != nil {
			s.mutations[i].Phase = journal.PhaseFailed
			s.mutations[i].Detail = failure.Error()
			continue
		}
		s.mutations[i].Phase = journal.PhaseReverted
		s.mutations[i].Detail = ""
	}
}

func (s *Session) remember(record journal.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.mutations {
		if s.mutations[i].MutationID == record.MutationID {
			s.mutations[i] = record

			return
		}
	}

	s.mutations = append(s.mutations, record)
}

func (s *Session) renewable(
	expiry time.Time,
	stillOutstanding map[string]bool,
) ([]journal.Record, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]journal.Record, 0, len(s.mutations))
	now := time.Now().UTC()
	dropped := 0

	for i := range s.mutations {
		if !s.mutations[i].Outstanding() {
			continue
		}

		if !stillOutstanding[s.mutations[i].MutationID] {
			s.mutations[i].Phase = journal.PhaseReverted
			s.mutations[i].Detail = detailTakenAway
			dropped++
			continue
		}

		s.mutations[i].ExpiresAt = expiry
		s.mutations[i].At = now

		renewal := s.mutations[i]
		renewal.Phase = journal.PhaseRenewed

		out = append(out, renewal)
	}

	return out, dropped
}

func (s *Session) outstanding() []journal.Record {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]journal.Record, 0, len(s.mutations))
	for i := len(s.mutations) - 1; i >= 0; i-- {
		if s.mutations[i].Outstanding() {
			out = append(out, s.mutations[i])
		}
	}

	return out
}

func revertWith(
	ctx context.Context,
	env inject.Env,
	log *journal.Journal,
	record journal.Record,
	lookup Registry,
) (journal.Record, error) {
	mutator, err := lookup(record.Kind)
	if err != nil {
		return record, err
	}

	notes := []string{}
	env.Note = func(note string) { notes = append(notes, note) }
	record.At = time.Now().UTC()

	switch err := mutator.Revert(ctx, env, record); {
	case err == nil:
		record.Phase = journal.PhaseReverted
		record.Detail = strings.Join(notes, detailSep)
	case errors.Is(err, dockerx.ErrContainerGone) && containerBound(record.Kind):
		record.Phase = journal.PhaseReverted
		record.Detail = detailTargetGone
	default:
		record.Phase = journal.PhaseFailed
		record.Detail = err.Error()
		_ = log.Append(record)
		return record, fmt.Errorf(
			errRevert,
			record.Kind,
			record.TargetName,
			err,
		)
	}

	return record, log.Append(record)
}

func containerBound(kind string) bool {
	return kind == inject.KindPause || kind == inject.KindDisconnect ||
		kind == inject.KindRestart || inject.NeedsEnv(kind)
}

func (s *Session) Restart(
	ctx context.Context,
	target dockerx.Target,
) error {
	if s.env.Docker == nil {
		return ErrNoDaemon
	}

	if refusal := dockerx.RefuseStop(target); refusal != nil {
		return refusal
	}

	running, err := s.env.Docker.Running(ctx, target.ID)
	if err != nil {
		return err
	}

	payload, err := journal.EncodePayload(
		inject.RestartPayload{WasRunning: running},
	)
	if err != nil {
		return err
	}

	record := journal.Record{
		MutationID: journal.NewID(),
		RunID:      s.runID,
		LeaseID:    s.lease.ID(),
		Kind:       inject.KindRestart,
		Daemon:     s.daemon(),
		TargetID:   target.ID,
		TargetName: target.Name,
		Payload:    payload,
		Phase:      journal.PhasePending,
		ExpiresAt:  s.lease.ExpiresAt(),
	}

	active, err := lock.Acquire(mutationPath(s.log.Path(), record.MutationID))
	if err != nil {
		return err
	}
	defer func() { _ = active.Release() }()

	if err := s.persist(record); err != nil {
		return err
	}

	if err := s.settleRestart(ctx, record, target); err != nil {
		return err
	}

	return nil
}

func (s *Session) settleRestart(
	ctx context.Context,
	record journal.Record,
	target dockerx.Target,
) error {
	record.At = time.Now().UTC()

	if err := s.env.Docker.Stop(ctx, target.ID); err != nil {
		record.Phase = journal.PhaseFailed
		record.Detail = err.Error()
		_ = s.persist(record)

		return err
	}

	if err := s.env.Docker.Start(ctx, target.ID); err != nil {
		record.Phase = journal.PhaseApplied
		record.Detail = err.Error()
		_ = s.persist(record)

		return err
	}

	record.Phase = journal.PhaseReverted
	return s.persist(record)
}

func (s *Session) Confirm(
	ctx context.Context,
	kind string,
	target dockerx.Target,
) (string, error) {
	mutator, err := s.lookup(kind)
	if err != nil {
		return "", err
	}

	method, confirmed, err := mutator.Confirm(ctx, s.env, target)
	if err != nil {
		return "", err
	}

	if !confirmed {
		return "", nil
	}

	return method, nil
}
