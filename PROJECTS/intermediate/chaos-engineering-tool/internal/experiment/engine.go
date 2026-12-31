/*
©AngelaMos | 2026
engine.go

Runs one experiment from the baseline to the verdict

The fault comes only after a baseline in which the target serves the valid
credential and refuses the invalid one. From then on every way out reverts it,
also after Ctrl-C or a panic. A target that khaos has restarted gets 30 seconds
to come back before it is measured. The pause between two rounds is a little
random, so that khaos never falls into step with a cache or timer of the target.

Key exports:
  Engine - Run() does it all. Replace Now and Wait, its clock, only together
  Injector - Applies, confirms and reverts a fault, so there is no Docker here
  Event, Stage, Reporter - Tell the terminal what the engine is doing

Connects to:
  verdict.go - Judge() makes the verdict, baselineUnmet() can stop a run early
  health.go - sampleFault() measures under the fault and can stop early as well
  injector.go - implements Injector with Docker
  experiment.go (cli) - calls Run() and prints the events
*/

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

	recoverySlack = 30 * time.Second

	jitterFraction = 0.2
)

type Event struct {
	Stage  Stage
	At     time.Time
	Detail string
}

type Reporter func(Event)

type Injector interface {
	Inject(ctx context.Context, kind, target string) error
	Confirm(ctx context.Context) (string, error)
	Revert(ctx context.Context) error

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

	e.emit(StageSettle, detailSettle)
	e.settled(
		ctx, spec, timing, observation.RestartedAt.Add(settleFor),
		probe.Disposition.Responded,
	)

	return observation, nil
}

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
