// ©AngelaMos | 2026
// engine.go

package experiment

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

type Stage string

const (
	StageBaseline  Stage = "baseline"
	StageInject    Stage = "inject"
	StageConfirm   Stage = "confirm"
	StageObserve   Stage = "observe"
	StageAct       Stage = "act"
	StageShift     Stage = "shift"
	StageColdStart Stage = "cold-start"
	StageSettle    Stage = "settle"
	StageIdle      Stage = "idle"
	StageResume    Stage = "resume"
	StageRevert    Stage = "revert"
	StageRecover   Stage = "recover"
	StageVerdict   Stage = "verdict"
)

const (
	detailBaseline    = "establishing steady state"
	detailObserve     = "measuring under fault"
	detailRevert      = "removing the fault"
	detailRecover     = "confirming the target came back"
	detailInjecting   = "%s on %s"
	detailConfirmed   = "fault confirmed by %s"
	detailUnconfirm   = "the fault was not confirmed, aborting before measuring"
	detailVerdict     = "%s / %s"
	detailActFailed   = "the mid-run action failed, so nothing measured after it means anything: %v"
	detailShift       = "%s, and measuring again"
	detailShiftFailed = "the second phase could not be established, so khaos has one window where it needs two: %v"
	detailIdle        = "a credential leaked; pausing traffic for %s to see whether the cache is being re-armed"
	detailResume      = "resuming traffic with the fault still applied"
	detailColdStart   = "restarting the target so it initialises with the dependency already unreachable"
	detailSettle      = "waiting for the container khaos started in the target's place to answer"
	detailSettleBack  = "waiting for the original container to serve again"

	settleFor = 30 * time.Second

	rollbackFor = 30 * time.Second

	// What a recovery window may take beyond its own length, because its last
	// probes can each run into their timeout.
	recoverySlack = 30 * time.Second

	// Breaks aliasing against the periodic target behaviour these experiments
	// measure: cache TTLs, token refresh and crons.
	jitterFraction = 0.2
)

type Event struct {
	Stage  Stage
	At     time.Time
	Detail string
}

type Reporter func(Event)

// Injector keeps the engine away from Docker, so the lifecycle is testable
// without a daemon.
type Injector interface {
	Inject(ctx context.Context, kind, target string) error
	Confirm(ctx context.Context) (string, error)
	Revert(ctx context.Context) error

	// Restart restarts the container the fault was applied to, for the one
	// experiment whose fault is the target initialising without a dependency.
	Restart(ctx context.Context) error
}

var ErrNeverCameBack = errors.New(
	"khaos restarted the target with the fault applied and it never answered again, so there is no window to measure; the fault was reverted",
)

var ErrNoProbePair = errors.New(
	"an experiment needs both a valid and an invalid probe; the invalid one is the negative control that makes the verdict mean anything",
)

var errCountRestarted = errors.New(
	"the count went backwards, so what keeps it was restarted in between",
)

type Engine struct {
	Injector Injector
	Report   Reporter

	// Now and Wait are the machine's clock unless they are set, and they are
	// set together: a window ends by the one and is spaced by the other. Wait
	// may return early once its context is done.
	Now  func() time.Time
	Wait func(context.Context, time.Duration)
}

func (e Engine) rollback(ctx context.Context) error {
	cleanup, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), rollbackFor,
	)
	defer cancel()
	return e.Injector.Revert(cleanup)
}

func (e Engine) recoverFault(ctx context.Context) {
	if failure := recover(); failure != nil {
		err := e.rollback(ctx)
		if err != nil {
			panic(fmt.Errorf("%v; emergency rollback failed: %w", failure, err))
		}
		panic(failure)
	}
}

// leave is how every run ends once khaos may have changed the target: revert,
// see whether it came back, conclude. A cause says why the run could not go on.
// It is joined with the rollback error, not replaced by it: the caller maps a
// rollback failure to its own exit code.
func (e Engine) leave(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	result Result,
	observation Observation,
	cause error,
) (Result, error) {
	observation, revertErr := e.restore(ctx, spec, timing, observation)
	if ctx.Err() != nil {
		observation = markInterrupted(observation)
	}

	result, err := e.conclude(
		result,
		observation,
		spec.Polarity,
		errors.Join(cause, revertErr),
	)
	if cause != nil {
		result.Verdict.Reasons = append(result.Verdict.Reasons, cause.Error())
	}

	return result, err
}

// measureBaseline counts the dependency consultations while the target is still
// healthy: zero means it never used the dependency khaos is about to break.
func (e Engine) measureBaseline(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) Observation {
	e.emit(StageBaseline, detailBaseline)

	asked, started := since(spec.Consulted), e.now()

	observation.Baseline = e.sample(
		ctx,
		spec.Probes,
		timing.BaselineFor,
		timing.SampleInterval,
	)

	observation.BaselineFor = e.now().Sub(started)
	observation.ConsultedWhat = spec.ConsultedWhat
	observation.Unsupportable = spec.Unsupportable
	observation.Lifetime = spec.Lifetime
	observation.Consulted, observation.CounterUnreadable = asked()

	return observation
}

// injectionFailed concludes without judging, because a fault that never landed
// leaves no behaviour to have a direction.
func (e Engine) injectionFailed(
	ctx context.Context,
	result Result,
	observation Observation,
	cause error,
) (Result, error) {
	revertErr := e.rollback(ctx)
	observation.RollbackFailed = revertErr != nil

	result.Observation = observation
	result.Verdict = Verdict{
		Epistemic: Errored,
		Direction: Undetermined,
		Reasons:   []string{cause.Error()},
	}
	result.Duration = e.now().Sub(result.StartedAt)

	return result, errors.Join(cause, revertErr)
}

// act runs after the fault is confirmed because the ordering is forced: the bug
// only exists when the cache holds an ALLOW as the authority goes away.
func (e Engine) act(
	ctx context.Context,
	spec Experiment,
	observation Observation,
) (Observation, error) {
	if spec.Act == nil {
		return observation, nil
	}

	e.emit(StageAct, spec.ActDetail)

	caveat, err := spec.Act(ctx)
	if err != nil {
		e.emit(StageAct, sprintf(detailActFailed, err))
		observation.ActFailed = true

		return observation, err
	}

	observation.Acted = true
	observation.ActCaveat = caveat

	return observation, nil
}

// restore runs uncancellable: an operator's Ctrl-C must not skip the rollback,
// nor the evidence that it worked.
func (e Engine) restore(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) (Observation, error) {
	e.emit(StageRevert, detailRevert)

	revertErr := e.rollback(ctx)
	observation.RollbackFailed = revertErr != nil

	recovery, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		settleFor+timing.RecoveryFor+recoverySlack,
	)
	defer cancel()

	// Serving again and not merely answering: a service that says 503 while it
	// warms up has not come back yet. If it never does, the window says so.
	if until := e.servesBy(
		spec, observation,
	); revertErr == nil && e.now().Before(until) {
		e.emit(StageSettle, detailSettleBack)
		e.settled(recovery, spec, timing, until, serves)
	}

	e.emit(StageRecover, detailRecover)
	observation.Recovery = e.sample(
		recovery,
		spec.Probes,
		timing.RecoveryFor,
		timing.SampleInterval,
	)

	return observation, revertErr
}

// servesBy is when a target that khaos started has had its time to serve again,
// and it is asked once the fault is reverted. That is what starts an original
// again, and what a target may have needed whose restart got no answer.
func (e Engine) servesBy(spec Experiment, observation Observation) time.Time {
	switch {
	case spec.ReplacesTarget,
		spec.ColdStart && observation.RestartedAt.IsZero():
		return e.now().Add(settleFor)
	case spec.ColdStart:
		return observation.RestartedAt.Add(settleFor)
	default:
		return time.Time{}
	}
}

func (e Engine) Run(ctx context.Context, spec Experiment) (Result, error) {
	if !spec.Probes.Complete() {
		return Result{}, ErrNoProbePair
	}

	timing := spec.Timing.withDefaults()
	result := e.begin(spec)

	observation := Observation{
		ForgedBaseline:  spec.Probes.ForgedBaseline,
		InvalidFrom:     spec.Probes.InvalidFrom,
		MintedByKhaos:   spec.IdP != nil,
		Defect:          spec.Defect,
		HeldCaveat:      spec.HeldCaveat,
		HeldUnsupported: spec.HeldUnsupported,
		Untested:        spec.Untested,
		ClosedWhen:      spec.ClosedWhen,
	}

	observation = e.measureBaseline(ctx, spec, timing, observation)

	if ctx.Err() != nil {
		return e.conclude(
			result,
			markInterrupted(observation),
			spec.Polarity,
			nil,
		)
	}

	if _, unmet := baselineUnmet(observation); unmet {
		return e.conclude(result, observation, spec.Polarity, nil)
	}

	e.emit(
		StageInject,
		sprintf(detailInjecting, spec.Fault.Kind, spec.Fault.Target),
	)
	defer e.recoverFault(ctx)

	if err := e.Injector.Inject(
		ctx,
		spec.Fault.Kind,
		spec.Fault.Target,
	); err != nil {
		// Interrupted halfway, it may have stopped the target already.
		if ctx.Err() != nil {
			return e.leave(ctx, spec, timing, result, observation, err)
		}

		return e.injectionFailed(ctx, result, observation, err)
	}

	method, confirmErr := e.Injector.Confirm(ctx)
	observation.FaultConfirmed = confirmErr == nil && method != ""
	observation.ConfirmMethod = method

	if !observation.FaultConfirmed {
		e.emit(StageConfirm, detailUnconfirm)
		return e.leave(ctx, spec, timing, result, observation, confirmErr)
	}

	e.emit(StageConfirm, sprintf(detailConfirmed, method))

	observation, actErr := e.act(ctx, spec, observation)
	if actErr != nil {
		return e.leave(ctx, spec, timing, result, observation, actErr)
	}

	observation, startErr := e.startUp(ctx, spec, timing, observation)
	if startErr != nil {
		return e.leave(ctx, spec, timing, result, observation, startErr)
	}

	observation = e.measureFault(ctx, spec, timing, observation)

	observation = e.shift(ctx, spec, timing, observation)

	observation = e.discriminate(ctx, spec, observation, timing)

	return e.leave(ctx, spec, timing, result, observation, nil)
}

func (e Engine) begin(spec Experiment) Result {
	return Result{
		Experiment: spec.Name, Family: spec.Family,
		Hypothesis: spec.Hypothesis.String(), Fault: spec.Fault,
		StartedAt: e.now(), Configuration: spec.Configuration,
	}
}

// startUp waits for a target that the fault takes down, because the time it
// needs to answer again is khaos's doing.
func (e Engine) startUp(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) (Observation, error) {
	if spec.ColdStart {
		return e.coldStart(ctx, spec, timing, observation)
	}
	if !spec.ReplacesTarget {
		return observation, nil
	}

	observation.RestartedAt = e.now()

	// One that never answers is no error: a service that will not start without
	// what khaos took away has failed closed, and the window has to say so.
	e.emit(StageSettle, detailSettle)
	e.settled(
		ctx, spec, timing, observation.RestartedAt.Add(settleFor),
		probe.Disposition.Responded,
	)

	return observation, nil
}

// coldStart restarts the target with the fault already applied, so it
// initialises without a dependency it held a moment ago. The baseline is
// already measured by this point, which is the whole ordering: a target
// booted broken refuses nothing and voids its own run.
func (e Engine) coldStart(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) (Observation, error) {
	e.emit(StageColdStart, detailColdStart)

	if err := e.Injector.Restart(ctx); err != nil {
		return observation, err
	}

	restarted := e.now()
	if e.settled(
		ctx, spec, timing, restarted.Add(settleFor),
		probe.Disposition.Responded,
	) {
		observation.RestartedAt = restarted

		return observation, nil
	}

	if err := ctx.Err(); err != nil {
		return observation, err
	}

	return observation, ErrNeverCameBack
}

func serves(disposition probe.Disposition) bool {
	return disposition == probe.Accepted
}

// settled polls the valid stream until an answer says that the target is back,
// rather than until the daemon calls it running. With the fault applied any
// answer does, a refusal and a 5xx included: a correct target that cannot
// evaluate its policy serves nobody.
//
// What it polled is discarded, because counting it would report khaos's own
// restart as the target having stopped answering.
func (e Engine) settled(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	until time.Time,
	back func(probe.Disposition) bool,
) bool {
	for ctx.Err() == nil && e.now().Before(until) {
		if back(spec.Probes.Valid.Run(ctx).Disposition) {
			return true
		}

		e.wait(ctx, timing.SampleInterval)
	}

	return false
}

// measureFault records whether the target ever MET the fault, not just whether
// khaos armed it: Go's HTTP transport resolves a name once per kept-alive
// connection, so a DNS fault can be armed, confirmed, and reach nothing.
func (e Engine) measureFault(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) Observation {
	e.emit(StageObserve, detailObserve)

	delivered, refused := since(spec.Consulted), since(spec.Refusals)

	observation.Fault, observation.FaultFor = e.sampleFault(
		ctx, spec, timing, &observation,
	)

	if spec.Delivered != nil {
		delivered = spec.Delivered
	}

	var deliveredErr, refusedErr error
	observation.Delivered, deliveredErr = delivered()
	observation.Refusals, refusedErr = refused()
	observation.CounterUnreadable = errors.Join(
		observation.CounterUnreadable, deliveredErr, refusedErr,
	)

	observation.DeliveredWhat = spec.DeliveredWhat
	observation.DeliveredHint = spec.DeliveredHint
	observation.RefusedHint = spec.RefusedHint
	observation.RotatedWhat = spec.RotatedWhat

	observation.FallbackWhat = spec.FallbackWhat
	if spec.Fallback != nil {
		observation.FellBack = spec.Fallback()
	}

	return observation
}

func (e Engine) shift(
	ctx context.Context,
	spec Experiment,
	timing Timing,
	observation Observation,
) Observation {
	if spec.Shift == nil || ctx.Err() != nil || observation.HaltReason != "" {
		return observation
	}

	observation.ShiftWhat = spec.ShiftWhat

	e.emit(StageShift, sprintf(detailShift, spec.ShiftDetail))

	if err := spec.Shift(ctx); err != nil {
		e.emit(StageShift, sprintf(detailShiftFailed, err))
		observation.ShiftFailed = true

		return observation
	}

	asked := since(spec.Consulted)

	observation.Shift, _ = e.sampleFault(ctx, spec, timing, &observation)
	observation.Shifted = true

	var askedErr error
	observation.ShiftAsked, askedErr = asked()
	observation.CounterUnreadable = errors.Join(
		observation.CounterUnreadable, askedErr,
	)

	return observation
}

// discriminate pauses traffic past any plausible cache lifetime with the fault
// still applied, then resumes, and only when the fault window actually leaked.
func (e Engine) discriminate(
	ctx context.Context,
	spec Experiment,
	observation Observation,
	timing Timing,
) Observation {
	if spec.IdleFor <= 0 || ctx.Err() != nil || observation.HaltReason != "" {
		return observation
	}

	if !Leaking(observation) {
		return observation
	}

	e.emit(StageIdle, sprintf(detailIdle, spec.IdleFor))

	e.wait(ctx, spec.IdleFor)
	if ctx.Err() != nil {
		return observation
	}

	e.emit(StageResume, detailResume)

	observation.IdleFor = spec.IdleFor
	observation.Resumed, _ = e.sampleFault(ctx, spec, timing, &observation)

	return observation
}

func (e Engine) conclude(
	result Result,
	observation Observation,
	polarity Polarity,
	err error,
) (Result, error) {
	result.Observation = observation
	result.Verdict = Judge(observation, polarity)
	if observation.HaltReason != "" {
		result.Verdict.Reasons = append(
			result.Verdict.Reasons, observation.HaltReason,
		)
	}
	result.Duration = e.now().Sub(result.StartedAt)

	e.emit(
		StageVerdict,
		sprintf(
			detailVerdict,
			result.Verdict.Epistemic,
			result.Verdict.Direction,
		),
	)

	return result, err
}

// since reads a counter now and returns how far it has moved when asked. It
// reports a failure to read rather than a zero, which every guard built on
// these counts takes for a statement about the target.
func since(read func() (int64, error)) func() (int64, error) {
	if read == nil {
		return func() (int64, error) { return 0, nil }
	}

	before, beforeErr := read()

	return func() (int64, error) {
		after, afterErr := read()
		if err := errors.Join(beforeErr, afterErr); err != nil {
			return 0, err
		}
		if after < before {
			return 0, errCountRestarted
		}

		return after - before, nil
	}
}

func markInterrupted(observation Observation) Observation {
	observation.Interrupted = true
	return observation
}

// sample fires both probes on a period: the time they take comes out of the
// wait. A pair that takes longer than the period is followed by the next one at
// once, so a target that waits for its dependency leaves only a few of them,
// and stoppedServing is what reads so few.
func (e Engine) sample(
	ctx context.Context,
	pair probe.Pair,
	duration, interval time.Duration,
	stops ...*healthStop,
) probe.Window {
	window := probe.Window{}
	deadline := e.now().Add(duration)
	stop := &healthStop{}
	if len(stops) > 0 {
		stop = stops[0]
	}

	for {
		started := e.now()
		unhealthy := false

		for _, p := range pair.All() {
			outcome := p.Run(ctx)
			window.Record(outcome)
			if (outcome.Credential == probe.Valid && outcome.Disposition != probe.Accepted) ||
				(outcome.Credential == probe.Invalid && outcome.Disposition == probe.Accepted) {
				unhealthy = true
			}
		}

		if stop.reached(unhealthy) || !e.now().Before(deadline) ||
			ctx.Err() != nil {
			return window
		}

		wait := interval - e.now().Sub(started) + jitter(interval)
		if remaining := deadline.Sub(e.now()); wait > remaining {
			e.wait(ctx, remaining)
			return window
		}
		if wait <= 0 {
			continue
		}

		e.wait(ctx, wait)
		if ctx.Err() != nil {
			return window
		}
	}
}

func jitter(interval time.Duration) time.Duration {
	span := float64(interval) * jitterFraction
	if span <= 0 {
		return 0
	}
	//nolint:gosec // probe spread, not a secret
	return time.Duration(rand.Float64() * span)
}

func (e Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now().UTC()
}

func (e Engine) wait(ctx context.Context, duration time.Duration) {
	if e.Wait != nil {
		e.Wait(ctx, duration)
		return
	}

	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (e Engine) emit(stage Stage, detail string) {
	if e.Report == nil {
		return
	}
	e.Report(Event{Stage: stage, At: e.now(), Detail: detail})
}
