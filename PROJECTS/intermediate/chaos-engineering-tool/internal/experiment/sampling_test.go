/*
©AngelaMos | 2026
sampling_test.go

Tests for how khaos paces its probes, and for targets that are slow or limited

The probes here take time of their own, so most tests run under synctest with
the clock that the engine has without skipClock. The pause between two rounds is
random, so a test that it could spoil repeats its run.

Tests:
  Slow probes still bring enough samples, and no round starts before its turn
  The steady state gets more than 5 rounds at any pace, the fault only its time
  A limit on requests does not decide a run, and the advice for it works
  A hold on too few decisions names what would bring more

Connects to:
  engine.go, experiment.go, verdict.go - the code under test
  engine_test.go - has scriptedProbe, scriptedInjector and spec()
  silence_test.go, open_end_test.go - have adviceIn() and mustJudge()
*/

package experiment

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

type slowProbe struct {
	credential probe.Credential
	delay      time.Duration
}

func (p slowProbe) Name() string { return "slow" }

func (p slowProbe) Describe() string             { return "a probe that takes its time" }
func (p slowProbe) Credential() probe.Credential { return p.credential }

func (p slowProbe) Run(ctx context.Context) probe.Outcome {
	select {
	case <-ctx.Done():
	case <-time.After(p.delay):
	}

	return probe.Outcome{
		At:          time.Now().UTC(),
		Credential:  p.credential,
		Disposition: probe.Accepted,
	}
}

type phase struct {
	delay, duration, interval, cancelAfter time.Duration
}

func (p phase) sampled(t *testing.T) (window probe.Window, took time.Duration) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if p.cancelAfter > 0 {
			time.AfterFunc(p.cancelAfter, cancel)
		}

		started := time.Now()
		window = Engine{}.sample(ctx, probe.Pair{
			Valid:   slowProbe{probe.Valid, p.delay},
			Invalid: slowProbe{probe.Invalid, p.delay},
		}, p.duration, p.interval)
		took = time.Since(started)
	})

	return window, took
}

func TestASlowProbeDoesNotCollapseTheSampleCount(t *testing.T) {
	for _, tc := range []struct {
		name    string
		delay   time.Duration
		atLeast int
	}{
		{"instant probes", 0, MinimumToClaimClosed},
		{
			"probes that take most of the period",
			DefaultSampleInterval * 2 / 5,
			MinimumToClaimClosed,
		},
		{
			"probes that take longer than the period",
			DefaultSampleInterval * 2,
			int(DefaultFaultFor / (4 * DefaultSampleInterval)),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window, _ := phase{
				delay:    tc.delay,
				duration: DefaultFaultFor,
				interval: DefaultSampleInterval,
			}.sampled(t)

			if got := window.Paired(); got < tc.atLeast {
				t.Fatalf(
					"collected %d paired samples in %v at a %v period with a %v probe, "+
						"want at least %d; a slow target must not silently drop the run below the "+
						"evidence floor",
					got,
					DefaultFaultFor,
					DefaultSampleInterval,
					tc.delay,
					tc.atLeast,
				)
			}
		})
	}
}

func TestSamplingAlwaysProducesAtLeastOnePair(t *testing.T) {
	window, _ := phase{interval: DefaultSampleInterval}.sampled(t)

	if window.Paired() < 1 {
		t.Fatal(
			"a zero-length phase produced no samples at all, so every verdict built on it " +
				"would be an artefact of the timing rather than the target",
		)
	}
}

func TestNoRoundStartsBeforeItsTurn(t *testing.T) {
	const windows = 20

	for _, duration := range []time.Duration{
		DefaultBaselineFor, DefaultFaultFor,
	} {
		for range windows {
			window, _ := phase{
				duration: duration, interval: DefaultSampleInterval,
			}.sampled(t)

			for last, outcome := range window.Valid.Outcomes[1:] {
				if gap := outcome.At.Sub(
					window.Valid.Outcomes[last].At,
				); gap < DefaultSampleInterval {
					t.Fatalf(
						"a round started %s after the one before, at a period of %s",
						gap,
						DefaultSampleInterval,
					)
				}
			}
		}
	}
}

func TestTheSteadyStateIsReadFromEnoughRoundsAtAnyPace(t *testing.T) {
	const runs = 20

	for name, asked := range map[string]Timing{
		"as khaos sets it": {},
		"a little slower":  {SampleInterval: 1200 * time.Millisecond},
		"every few seconds": {
			SampleInterval: DefaultRecoveryFor,
		},
		"in windows shorter than the period": {
			SampleInterval: 2 * time.Second,
			BaselineFor:    time.Second,
			RecoveryFor:    time.Second,
		},
	} {
		t.Run(name, func(t *testing.T) {
			for range runs {
				synctest.Test(t, func(t *testing.T) {
					faulted, calls := false, 0
					run := spec(
						scriptedProbe{
							probe.Valid, probe.Accepted, probe.Accepted,
							&faulted, &calls,
						},
						scriptedProbe{
							probe.Invalid, probe.Rejected, probe.Rejected,
							&faulted, &calls,
						},
					)
					run.Timing = asked

					result, err := Engine{
						Injector: &scriptedInjector{faulted: &faulted},
					}.Run(t.Context(), run)
					if err != nil {
						t.Fatal(err)
					}

					for name, window := range map[string]probe.Window{
						"before": result.Observation.Baseline,
						"after":  result.Observation.Recovery,
					} {
						if paired := window.Paired(); paired <= MinimumPaired {
							t.Fatalf(
								"%d rounds %s the fault, so one lost probe leaves fewer than %d",
								paired,
								name,
								MinimumPaired,
							)
						}
					}
				})
			}
		})
	}
}

func TestAFaultLastsNoLongerThanAsked(t *testing.T) {
	asked := Timing{SampleInterval: time.Minute, FaultFor: time.Second}

	if got := asked.withDefaults().FaultFor; got != asked.FaultFor {
		t.Fatalf(
			"a fault asked for %s would be held for %s", asked.FaultFor, got,
		)
	}
}

func TestATargetThatIsSlowToAnswerIsNotCalledDownAfterwards(t *testing.T) {
	const answersIn = 3 * time.Second

	synctest.Test(t, func(t *testing.T) {
		faulted, calls := false, 0
		slow := func(
			credential probe.Credential, answer probe.Disposition,
		) probe.Probe {
			return delayed{scriptedProbe{
				credential, answer, answer, &faulted, &calls,
			}, answersIn}
		}
		run := spec(
			slow(probe.Valid, probe.Accepted),
			slow(probe.Invalid, probe.Rejected),
		)
		run.Timing = Timing{
			BaselineFor: time.Minute, FaultFor: 5 * time.Minute,
		}

		result, err := Engine{
			Injector: &scriptedInjector{faulted: &faulted},
		}.Run(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}

		if result.Verdict.Recovery != Unobserved ||
			!hasReason(result.Verdict, "--recover-for") {
			t.Fatalf(
				"recovery = %s after %d healthy round(s): %v",
				result.Verdict.Recovery,
				result.Observation.Recovery.Paired(),
				result.Verdict.Reasons,
			)
		}
	})
}

type delayed struct {
	probe.Probe

	by time.Duration
}

func (d delayed) Run(ctx context.Context) probe.Outcome {
	time.Sleep(d.by)

	return d.Probe.Run(ctx)
}

type limited struct {
	probe.Probe

	allowed *time.Time
}

func (l limited) Run(ctx context.Context) probe.Outcome {
	if time.Since(*l.allowed) < DefaultSampleInterval {
		return probe.Outcome{
			At: time.Now().UTC(), Credential: l.Credential(),
			Disposition: probe.Throttled,
		}
	}
	*l.allowed = time.Now()

	return l.Probe.Run(ctx)
}

func TestALimitAtThePaceOfKhaosDoesNotDecideARun(t *testing.T) {
	const runs = 20

	for name, each := range map[string]struct {
		revoked probe.Disposition
		want    Direction
		defect  bool
	}{
		"of a target that goes on honouring a revoked credential": {
			probe.Accepted, Permitted, true,
		},
		"of a target that refuses it": {probe.Rejected, Held, false},
	} {
		t.Run(name, func(t *testing.T) {
			for range runs {
				synctest.Test(t, func(t *testing.T) {
					faulted, calls := false, 0
					behindALimit := func(
						credential probe.Credential,
						before, during probe.Disposition,
					) probe.Probe {
						return limited{scriptedProbe{
							credential, before, during, &faulted, &calls,
						}, new(time.Time)}
					}
					run := spec(
						behindALimit(
							probe.Valid, probe.Accepted, probe.Accepted,
						),
						behindALimit(
							probe.Invalid, probe.Rejected, probe.Rejected,
						),
					)
					run.Probes.Revoked = behindALimit(
						probe.Revoked, probe.Accepted, each.revoked,
					)
					run.Act = func(context.Context) (string, error) {
						return "", nil
					}

					result, err := Engine{
						Injector: &scriptedInjector{faulted: &faulted},
					}.Run(t.Context(), run)
					if err != nil {
						t.Fatal(err)
					}

					mustJudge(t, result.Verdict, each.want, each.defect)
					if result.Verdict.Recovery != Recovered {
						t.Fatalf(
							"recovery = %s after %v and %v",
							result.Verdict.Recovery,
							result.Observation.Recovery.Valid.Distribution(),
							result.Observation.Recovery.Invalid.Distribution(),
						)
					}
				})
			}
		})
	}
}

type allowance struct {
	perSecond, burst, left float64

	at time.Time
}

func (a *allowance) spend() bool {
	a.left = min(
		a.burst, a.left+time.Since(a.at).Seconds()*a.perSecond,
	)
	a.at = time.Now()
	if a.left < 1 {
		return false
	}
	a.left--

	return true
}

type rationed struct {
	probe.Probe

	of *allowance
}

func (r rationed) Run(ctx context.Context) probe.Outcome {
	if !r.of.spend() {
		return probe.Outcome{
			At: time.Now().UTC(), Credential: r.Credential(),
			Disposition: probe.Throttled,
		}
	}

	return r.Probe.Run(ctx)
}

func runRationed(
	t *testing.T, timing Timing, perSecond, burst float64, credentials int,
) (verdict Verdict) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		faulted, calls := false, 0
		shared := &allowance{
			perSecond: perSecond, burst: burst, left: burst, at: time.Now(),
		}
		rationing := func(
			credential probe.Credential, before, during probe.Disposition,
		) probe.Probe {
			return rationed{scriptedProbe{
				credential, before, during, &faulted, &calls,
			}, shared}
		}

		run := spec(
			rationing(probe.Valid, probe.Accepted, probe.Accepted),
			rationing(probe.Invalid, probe.Rejected, probe.Rejected),
		)
		run.Timing = timing
		if credentials > 2 {
			run.Probes.Revoked = rationing(
				probe.Revoked, probe.Accepted, probe.Rejected,
			)
			run.Act = func(context.Context) (string, error) { return "", nil }
		}

		result, err := Engine{
			Injector: &scriptedInjector{faulted: &faulted},
		}.Run(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}
		verdict = result.Verdict
	})

	return verdict
}

func TestWhatKhaosAdvisesForATargetWithALimitLeadsToAVerdict(t *testing.T) {
	const runs = 20

	for name, each := range map[string]struct {
		timing    Timing
		concludes bool
	}{
		"at the pace khaos sets": {Timing{}, false},
		"at the pace it advises": {
			Timing{
				SampleInterval: advisedSampleEvery, FaultFor: advisedFaultFor,
			}, true,
		},
	} {
		for _, limit := range []struct {
			perSecond   float64
			credentials int
		}{{2, 2}, {3, 2}, {3, 3}} {
			t.Run(sprintf(
				"%v a second for %d credentials %s",
				limit.perSecond, limit.credentials, name,
			), func(t *testing.T) {
				for range runs {
					verdict := runRationed(
						t, each.timing, limit.perSecond, limit.perSecond,
						limit.credentials,
					)

					if verdict.Conclusive != each.concludes || verdict.Defect {
						t.Fatalf(
							"%s / %s conclusive=%v defect=%v: %v",
							verdict.Epistemic, verdict.Direction,
							verdict.Conclusive, verdict.Defect,
							verdict.Reasons,
						)
					}
					for _, advice := range []string{
						"a limit that counts these requests together",
						sprintf(
							"allow at least %d of them at once",
							limit.credentials,
						),
						"--sample-every " + advisedSampleEvery.String(),
						"--fault-for " + advisedFaultFor.String(),
					} {
						if advised := hasReason(
							verdict, advice,
						); advised == each.concludes {
							t.Errorf(
								"advised %s=%v: %v",
								advice, advised, verdict.Reasons,
							)
						}
					}
				}
			})
		}
	}
}

func TestALimitBelowOneRoundOfRequestsIsNamedAtEveryPace(t *testing.T) {
	const runs = 5

	for name, limit := range map[string]struct {
		perSecond, burst float64
		credentials      int
	}{
		"ten a second, one at a time":             {10, 1, 2},
		"two a second and at once, of three sent": {2, 2, 3},
	} {
		for _, pace := range []time.Duration{
			DefaultSampleInterval, advisedSampleEvery, 4 * time.Second,
		} {
			t.Run(sprintf("%s every %s", name, pace), func(t *testing.T) {
				for range runs {
					verdict := runRationed(t, Timing{
						SampleInterval: pace, FaultFor: time.Minute,
					}, limit.perSecond, limit.burst, limit.credentials)

					if verdict.Epistemic != BaselineNotMet ||
						!hasReason(verdict, sprintf(
							"allow at least %d of them at once",
							limit.credentials,
						)) {
						t.Fatalf(
							"%s / %s: %v",
							verdict.Epistemic, verdict.Direction,
							verdict.Reasons,
						)
					}
				}
			})
		}
	}
}

func TestAHoldOnTooFewDecisionsNamesWhatBringsMore(t *testing.T) {
	const few = MinimumToClaimClosed - 1

	served := repeat(probe.Accepted, conclusiveSamples)
	refused := repeat(probe.Rejected, conclusiveSamples)

	for name, each := range map[string]struct {
		valid, invalid []probe.Disposition
		declared       []probe.Disposition
		advice         string
	}{
		"in a window with room for few": {
			valid: served[:few], invalid: refused[:few],
		},
		"in one with room for few, and every other stranger got a 429": {
			valid: served[:few-1],
			invalid: byTurns(
				probe.Rejected, probe.Throttled, (few-1)/2,
			),
			advice: adviceOtherURL,
		},
		"every other stranger got a 429": {
			valid: served,
			invalid: byTurns(
				probe.Rejected, probe.Throttled, conclusiveSamples/2,
			),
			advice: adviceOtherURL,
		},
		"every other answer to the valid one was a redirect": {
			valid: byTurns(
				probe.Accepted, probe.Redirected, conclusiveSamples/2,
			),
			invalid: refused, advice: adviceOtherURL,
		},
		"every other stranger was cut off": {
			valid: served,
			invalid: byTurns(
				probe.Rejected, probe.Unreachable, conclusiveSamples/2,
			),
		},
		"a 429 is its refusal, and every other valid one was cut off": {
			valid: byTurns(
				probe.Accepted, probe.Unreachable, conclusiveSamples/2,
			),
			invalid:  repeat(probe.Throttled, conclusiveSamples),
			declared: throttles,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(each.valid, each.invalid)
			observation.ClosedWhen = each.declared

			verdict := Judge(observation, controlPolarity)
			if verdict.Direction != Held || verdict.Conclusive ||
				!hasReason(verdict, "--fault-for") {
				t.Fatalf(
					"%s / %s conclusive=%v: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					verdict.Reasons,
				)
			}
			if advice := adviceIn(verdict); advice != each.advice {
				t.Errorf(
					"khaos advises %q, want %q: %v",
					advice, each.advice, verdict.Reasons,
				)
			}
		})
	}
}

func TestSamplingEndsWhenItsWindowDoes(t *testing.T) {
	const cancelled = 700 * time.Millisecond

	for name, each := range map[string]struct {
		phase phase
		want  time.Duration
	}{
		"after the requested duration": {
			phase: phase{
				duration: DefaultBaselineFor, interval: DefaultSampleInterval,
			},
			want: DefaultBaselineFor,
		},
		"although the period is longer than the window": {
			phase: phase{
				duration: DefaultSampleInterval, interval: DefaultBaselineFor,
			},
			want: DefaultSampleInterval,
		},
		"at once when the run is cancelled": {
			phase: phase{
				duration: DefaultBaselineFor, interval: DefaultSampleInterval,
				cancelAfter: cancelled,
			},
			want: cancelled,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, took := each.phase.sampled(t); took != each.want {
				t.Fatalf("sampling took %s, want %s", took, each.want)
			}
		})
	}
}
