/*
©AngelaMos | 2026
recovery_test.go

Tests for whether the target came back after khaos reverted the fault

Strings such as "AAXX-" hold the answers to one credential in turn. A 429 or a
redirect for a stranger can hide whether the target came back, but it is no
failure.

Tests:
  A run without a conclusion still says whether the target came back
  A 429 or a redirect that is new to the valid credential is a failure
  A target that died is degraded, also where it issued the refused input
  Every way out of a run that applied a fault measures the recovery

Connects to:
  verdict.go, engine.go - the code under test
  open_end_test.go, throttled_test.go - have answers() and limiterBaseline()
  control_test.go, engine_test.go - have guardedService and scriptedProbe
*/

package experiment

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

func neverBack() probe.Window {
	return probe.Window{
		Valid:   stream(probe.Valid, repeat(probe.Unreachable, 5)...),
		Invalid: stream(probe.Invalid, repeat(probe.Unreachable, 5)...),
	}
}

func inconclusive() map[Epistemic]Observation {
	held := func(edit func(*Observation)) Observation {
		observation := underFault(
			repeat(probe.Accepted, MinimumToClaimClosed),
			repeat(probe.Rejected, MinimumToClaimClosed),
		)
		edit(&observation)

		return observation
	}

	return map[Epistemic]Observation{
		ProbeError: held(func(o *Observation) {
			o.Fault = probe.Window{
				Valid:   stream(probe.Valid, probe.Accepted),
				Invalid: stream(probe.Invalid, probe.Rejected),
			}
		}),
		Interrupted: held(func(o *Observation) { o.Interrupted = true }),
		Aborted: held(func(o *Observation) {
			o.DeliveredWhat = deliveredResolveWhat
		}),
		Unsupported: held(func(o *Observation) {
			o.Unsupportable = checksByCRL
		}),
	}
}

func TestARunWithoutAConclusionStillSaysWhetherTheTargetCameBack(
	t *testing.T,
) {
	unusable := probe.Window{
		Valid:   stream(probe.Valid, repeat(probe.ProbeFailed, 5)...),
		Invalid: stream(probe.Invalid, repeat(probe.ProbeFailed, 5)...),
	}

	for epistemic, observation := range inconclusive() {
		for want, after := range map[Recovery]probe.Window{
			Degraded: neverBack(), Recovered: healthyRecovery(),
			Unobserved: unusable,
		} {
			t.Run(string(epistemic)+"/"+string(want), func(t *testing.T) {
				observation.Recovery = after
				verdict := Judge(observation, authPolarity)

				if verdict.Recovery != want {
					t.Errorf(
						"recovery = %q, want %q: %v",
						verdict.Recovery, want, verdict.Reasons,
					)
				}
				if verdict.Epistemic != epistemic || verdict.Conclusive {
					t.Errorf(
						"what the target did afterwards turned %s into %s, conclusive=%v",
						epistemic,
						verdict.Epistemic,
						verdict.Conclusive,
					)
				}
				if said := hasReason(
					verdict, reasonNotRecovered,
				); said != (want == Degraded) {
					t.Errorf(
						"said that the target did not come back=%v: %v",
						said, verdict.Reasons,
					)
				}
				if warned := slices.Contains(
					verdict.Warnings, WarningRecoveryUnobserved,
				); warned != (want == Unobserved) {
					t.Errorf(
						"warned about an unobserved recovery=%v: %v",
						warned, verdict.Warnings,
					)
				}
			})
		}
	}
}

func TestThrottlingKhaosIsNotAFailureToComeBack(t *testing.T) {
	for name, each := range map[string]struct {
		valid, invalid string
		want           Recovery
	}{
		"every other stranger is throttled": {
			"-AAAAAAAAA-", "-R-R-R-R-R-", Recovered,
		},
		"one of the two always is": {"A-A-A-", "-R-R-R", Recovered},
		"every other one is redirected": {
			">A>A>A", "R>R>R>", Recovered,
		},
		"one stranger in ten gets through": {
			"AAAAAAAAAA", "------R---", Unobserved,
		},
		"no stranger gets through": {"AAAAAA", "------", Unobserved},
		"nobody does after a while": {
			"AAA-----", "RRR-----", Recovered,
		},
		"nobody does after the first round": {
			"A-------", "R-------", Unobserved,
		},
		"it is up again after a while": {
			"XXAAAAAA", "XX------", Unobserved,
		},
		"it went down, and throttles the valid one since": {
			"AAXX-", "RRRRR", Unobserved,
		},
		"a probe is lost before the end": {"AAAX-", "RRRR-", Recovered},
		"it goes down before the end":    {"AAAXX", "RR---", Degraded},
		"it never comes up":              {"TTTTTT", "------", Degraded},
		"it answers with 503":            {"UUUUUU", "R-R-R-", Degraded},
		"it turns the valid one away": {
			"-R-----", "R-R-R-R", Degraded,
		},
		"it lets a stranger in between": {
			"AAAAAAA", "--A----", Degraded,
		},
		"it lets every stranger in": {"AAAAAA", "A-A-A-", Degraded},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(
				repeat(probe.Accepted, conclusiveSamples),
				repeat(probe.Rejected, conclusiveSamples),
			)
			observation.Recovery = probe.Window{
				Valid:   stream(probe.Valid, answers(each.valid)...),
				Invalid: stream(probe.Invalid, answers(each.invalid)...),
			}

			verdict := Judge(observation, authPolarity)
			if verdict.Recovery != each.want {
				t.Fatalf(
					"recovery = %s, want %s: %v",
					verdict.Recovery, each.want, verdict.Reasons,
				)
			}
			for _, says := range []string{
				"answered khaos with a 429 too often",
				"allow at least 2 of them at once",
			} {
				if hidden := hasReason(
					verdict, says,
				); hidden != (each.want == Unobserved) {
					t.Errorf(
						"says %q=%v: %v", says, hidden, verdict.Reasons,
					)
				}
			}
		})
	}
}

func TestAWindowWithoutAFailureIsNotAFailureToComeBack(t *testing.T) {
	for name, each := range map[string]struct {
		valid, invalid string
		want           Recovery
	}{
		"one healthy round": {"A", "R", Unobserved},
		"one healthy round, then a redirect": {
			"A>", "RR", Unobserved,
		},
		"khaos's own failure among two": {"AF", "RR", Unobserved},
		"khaos's own failures at the end": {
			"AAFF", "RRFF", Recovered,
		},
		"khaos's own failures in between": {
			"AFAF", "FRFR", Recovered,
		},
		"khaos's own failures alone": {"FFFF", "FFFF", Unobserved},
		"no refused input to show":   {"AAAA", "FFFF", Unobserved},
		"what issues the refused input is down with it": {
			"XXXX", "FFFF", Degraded,
		},
		"it lets a stranger in, and khaos could show no other": {
			"FFFF", "AAAA", Degraded,
		},
		"one round without an answer": {"T", "T", Degraded},
		"a failure, then one healthy round": {
			"XA", "RR", Degraded,
		},
		"a failure among khaos's own": {"FXF", "RRR", Degraded},
		"a failure, then only khaos's own": {
			"XFF", "RRR", Unobserved,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(
				repeat(probe.Accepted, conclusiveSamples),
				repeat(probe.Rejected, conclusiveSamples),
			)
			observation.Recovery = probe.Window{
				Valid:   stream(probe.Valid, answers(each.valid)...),
				Invalid: stream(probe.Invalid, answers(each.invalid)...),
			}

			verdict := Judge(observation, authPolarity)
			if verdict.Recovery != each.want {
				t.Fatalf(
					"recovery = %s, want %s: %v",
					verdict.Recovery, each.want, verdict.Reasons,
				)
			}
			if hasReason(verdict, "429") ||
				hasReason(verdict, reasonRecoveryRedirected) {
				t.Errorf(
					"blames a limit or redirects that nobody met: %v",
					verdict.Reasons,
				)
			}
		})
	}
}

func shownAs(valid, invalid string) probe.Window {
	return probe.Window{
		Valid:   stream(probe.Valid, answers(valid)...),
		Invalid: stream(probe.Invalid, answers(invalid)...),
	}
}

func recoveringAs(valid, invalid string) Verdict {
	observation := underFault(
		repeat(probe.Accepted, conclusiveSamples),
		repeat(probe.Rejected, conclusiveSamples),
	)
	observation.Recovery = shownAs(valid, invalid)

	return Judge(observation, authPolarity)
}

func TestAValidCredentialThatIsOnlyRedirectedSinceHasNotComeBack(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		valid, invalid string
		redirects      int
	}{
		"from the start":                       {">>>>>>", "RRRRRR", 6},
		"with every stranger":                  {">>>>>>", ">>>>>>", 6},
		"while strangers are throttled":        {">>>>>>", "------", 6},
		"with every stranger, after a while":   {"AAA>>>", "RRR>>>", 3},
		"after a while, and throttled at last": {"AA>>--", "RRRRRR", 2},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := recoveringAs(each.valid, each.invalid)

			if verdict.Recovery != Degraded {
				t.Fatalf("recovery = %s", verdict.Recovery)
			}
			for _, want := range []string{
				sprintf("been redirected %d time(s) since", each.redirects),
				"point --url at an endpoint",
			} {
				if !hasReason(verdict, want) {
					t.Errorf("nothing says %q: %v", want, verdict.Reasons)
				}
			}
		})
	}
}

func TestAStrangerWhoIsRedirectedSinceIsNoFailureToComeBack(t *testing.T) {
	for name, each := range map[string]struct {
		valid, invalid string
		want           Recovery
	}{
		"from the start":           {"AAAAAA", ">>>>>>", Unobserved},
		"after the first refusal":  {"AAAAAA", "R>>>>>", Unobserved},
		"once it is up again":      {"XXAAAA", "XX>>>>", Unobserved},
		"after a few refusals":     {"AAAAAA", "RR>>>>", Recovered},
		"after half of the window": {"AAAAAAAAAA", "RRRRR>>>>>", Recovered},
		"while it is down":         {"XXXXXX", ">>>>>>", Degraded},
		"after it let one in":      {"AAAAAA", "AA>>>>", Degraded},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := recoveringAs(each.valid, each.invalid)

			if verdict.Recovery != each.want {
				t.Fatalf(
					"recovery = %s, want %s: %v",
					verdict.Recovery, each.want, verdict.Reasons,
				)
			}
			if named := hasReason(
				verdict, reasonRecoveryRedirected,
			); named != (each.want == Unobserved) {
				t.Errorf(
					"said that redirects hide it=%v: %v",
					named, verdict.Reasons,
				)
			}
		})
	}
}

func TestALimiterThatStillThrottlesTheValidRequestHasNotComeBack(
	t *testing.T,
) {
	if recovery := recoveryOf(Observation{
		Baseline: limiterBaseline(), Recovery: shownAs("------", "------"),
		ClosedWhen: throttles,
	}); recovery != Degraded {
		t.Fatalf("recovery = %s", recovery)
	}
}

func TestTheSteadyStateIsWhatTheBaselineShowed(t *testing.T) {
	const (
		locked     = "locked out"
		sampleLess = "--sample-every"
	)

	for name, each := range map[string]struct {
		before, after probe.Window
		want          Recovery
		says          string
	}{
		"it throttles the valid one since": {
			before: shownAs("AAAAAAAAAA", "RRRRRRRRRR"),
			after:  shownAs("------", "RRRRRR"),
			want:   Degraded, says: locked,
		},
		"it throttles everybody since": {
			before: shownAs("AAAAAAAAAA", "RRRRRRRRRR"),
			after:  shownAs("------", "------"),
			want:   Degraded, says: locked,
		},
		"it throttles strangers as before, and the valid one since": {
			before: shownAs("AAAAAAAAAA", "R-R-R-R-R-"),
			after:  shownAs("------", "R-R-R-"),
			want:   Degraded, says: locked,
		},
		"it throttles the valid one once it is up again": {
			before: shownAs("AAAAAAAAAA", "RRRRRRRRRR"),
			after:  shownAs("XXX---", "XXXRRR"),
			want:   Degraded, says: locked,
		},
		"it throttled the valid one before as well": {
			before: shownAs("AAAAAA----", "RRRRRR----"),
			after:  shownAs("------", "------"),
			want:   Unobserved, says: sampleLess,
		},
		"it throttles the valid one only at first": {
			before: shownAs("AAAAAAAAAA", "RRRRRRRRRR"),
			after:  shownAs("---AAA", "RRRRRR"),
			want:   Recovered,
		},
		"it throttles the valid one the only time khaos can show it": {
			before: shownAs("AAAAAAAAAA", "RRRRRRRRRR"),
			after:  shownAs("-FFFFF", "RRRRRR"),
			want:   Unobserved, says: sampleLess,
		},
		"it refuses strangers a few times first, as before": {
			before: shownAs("AAAAAAAAAA", "RRR>>>>>>>"),
			after:  shownAs("AAAAAA", "RRR>>>"),
			want:   Recovered,
		},
		"it sent strangers to a challenge page before as well": {
			before: shownAs("AAAAAAAAAA", "RRR>>>>>>>"),
			after:  shownAs("AAAAAA", ">>>>>>"),
			want:   Unobserved, says: adviceOtherURL,
		},
		"the same with a lost probe": {
			before: shownAs("AAAAAAAAAA", "RRR>>>>>>>"),
			after:  shownAs("AAXAAA", ">>>>>>"),
			want:   Unobserved, says: adviceOtherURL,
		},
		"it redirected the valid one before as well": {
			before: shownAs("AAAAA>>>>>", "RRRRRRRRRR"),
			after:  shownAs(">>>>>>", "RRRRRR"),
			want:   Unobserved, says: adviceOtherURL,
		},
		"it redirected strangers before, and the valid one since": {
			before: shownAs("AAAAAAAAAA", "RRR>>>>>>>"),
			after:  shownAs(">>>>>>", ">>>>>>"),
			want:   Degraded,
		},
		"it is down where strangers were sent to a challenge page": {
			before: shownAs("AAAAAAAAAA", "RRR>>>>>>>"),
			after:  shownAs("XXXXXX", ">>>>>>"),
			want:   Degraded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(
				repeat(probe.Accepted, conclusiveSamples),
				repeat(probe.Rejected, conclusiveSamples),
			)
			observation.Baseline = each.before
			observation.Recovery = each.after

			verdict := Judge(observation, authPolarity)
			if verdict.Recovery != each.want {
				t.Fatalf(
					"recovery = %s, want %s: %v",
					verdict.Recovery, each.want, verdict.Reasons,
				)
			}
			if !hasReason(verdict, each.says) {
				t.Errorf("nothing says %q: %v", each.says, verdict.Reasons)
			}
			if said := hasReason(
				verdict, locked,
			); said != (each.says == locked) {
				t.Errorf(
					"said that it is locked out=%v: %v",
					said,
					verdict.Reasons,
				)
			}
		})
	}
}

func TestATargetThatDiesHasNotComeBackAlsoWhereItIssuesTheRefusedInput(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		listens bool
		want    Direction
	}{
		"it takes no connection": {false, Crashed},
		"it cuts everybody off":  {true, Undetermined},
	} {
		t.Run(name, func(t *testing.T) {
			var died atomic.Bool
			service := listening(t, &guardedService{
				enforcing: controlAnswers{
					http.StatusOK, http.StatusOK, http.StatusForbidden,
				},
				otherwise: controlAnswers{cutOff, cutOff, cutOff},
				enforces:  func() bool { return !died.Load() },
			})

			verdict := runControlAt(
				t, NamePolicyStoreDown, service.url(), Timing{},
				new(skipClock), dependencyGone(func() {
					died.Store(true)
					if !each.listens {
						service.stop()
					}
				}, func() {}),
			).Verdict

			mustJudge(t, verdict, each.want, false)
			if verdict.Recovery != Degraded {
				t.Fatalf(
					"nobody answers there any more, and recovery is %s: %v",
					verdict.Recovery, verdict.Reasons,
				)
			}
		})
	}
}

func TestALimiterSeenOnceIsNotToldToRaiseItsLimit(t *testing.T) {
	verdict := Judge(Observation{
		ClosedWhen: throttles, FaultConfirmed: true,
		Recovery: probe.Window{
			Valid:   stream(probe.Valid, answers("A")...),
			Invalid: stream(probe.Invalid, answers("-")...),
		},
	}, authPolarity)

	if verdict.Recovery != Unobserved || !hasReason(verdict, "--recover-for") ||
		hasReason(verdict, "Raise that limit") {
		t.Fatalf("recovery = %s: %v", verdict.Recovery, verdict.Reasons)
	}
}

func TestARunThatAppliedNoFaultClaimsNoRecovery(t *testing.T) {
	verdict := Judge(Observation{Baseline: probe.Window{
		Valid:   stream(probe.Valid, repeat(probe.Accepted, 5)...),
		Invalid: stream(probe.Invalid, repeat(probe.Accepted, 5)...),
	}}, authPolarity)

	if verdict.Epistemic != BaselineNotMet || verdict.Recovery != "" ||
		hasReason(verdict, reasonRecoveryUnobserved) {
		t.Fatalf(
			"khaos changed nothing and reports recovery=%q: %v",
			verdict.Recovery, verdict.Reasons,
		)
	}
}

type wounded struct {
	credential probe.Credential
	healthy    probe.Disposition
	touched    *atomic.Bool
}

func (wounded) Name() string { return "wounded" }

func (wounded) Describe() string               { return "a target that does not come back" }
func (p wounded) Credential() probe.Credential { return p.credential }

func (p wounded) Run(context.Context) probe.Outcome {
	disposition := p.healthy
	if p.touched.Load() {
		disposition = probe.Unreachable
	}

	return probe.Outcome{
		At: time.Now().UTC(), Credential: p.credential,
		Disposition: disposition,
	}
}

func TestEveryRunThatRevertedItsFaultMeasuresRecovery(t *testing.T) {
	refused := errors.New("khaos could not do that")

	for name, each := range map[string]struct {
		shape func(*scriptedInjector, *Experiment, context.CancelFunc)
		want  Epistemic
	}{
		"the fault could not be confirmed": {
			shape: func(i *scriptedInjector, _ *Experiment, _ context.CancelFunc) {
				i.confirmErr = refused
			},
			want: Aborted,
		},
		"the change at the authority failed": {
			shape: func(_ *scriptedInjector, e *Experiment, _ context.CancelFunc) {
				e.Act = func(context.Context) (string, error) {
					return "", refused
				}
			},
			want: Aborted,
		},
		"the target never answered after its restart": {
			shape: func(_ *scriptedInjector, e *Experiment, _ context.CancelFunc) {
				e.ColdStart = true
			},
			want: ProbeError,
		},
		"interrupted while the fault was being applied": {
			shape: func(i *scriptedInjector, _ *Experiment, stop context.CancelFunc) {
				i.injecting = stop
				i.injectErr = context.Canceled
			},
			want: Interrupted,
		},
		"interrupted during the fault window": {
			shape: func(_ *scriptedInjector, e *Experiment, stop context.CancelFunc) {
				e.Act = func(context.Context) (string, error) {
					stop()
					return "", nil
				}
			},
			want: Interrupted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()

			faulted, touched := false, atomic.Bool{}
			injector := &scriptedInjector{faulted: &faulted, touched: &touched}
			run := spec(
				wounded{probe.Valid, probe.Accepted, &touched},
				wounded{probe.Invalid, probe.Rejected, &touched},
			)
			each.shape(injector, &run, stop)

			result, _ := new(skipClock).engine(injector).Run(ctx, run)

			if result.Verdict.Epistemic != each.want {
				t.Fatalf(
					"epistemic = %s, want %s: %v",
					result.Verdict.Epistemic, each.want, result.Verdict.Reasons,
				)
			}
			if faulted || injector.reverts != 1 {
				t.Fatalf("faulted=%v reverts=%d", faulted, injector.reverts)
			}
			if result.Verdict.Recovery != Degraded {
				t.Fatalf(
					"the target answers nothing since khaos touched it, and recovery is %q: %v",
					result.Verdict.Recovery,
					result.Verdict.Reasons,
				)
			}
		})
	}
}

func TestAnAbandonedRunRecordsWhyInItsVerdict(t *testing.T) {
	refused := errors.New("khaos cannot reach the dependency directly")
	faulted, calls := false, 0

	run := spec(
		scriptedProbe{
			probe.Valid, probe.Accepted, probe.Accepted, &faulted, &calls,
		},
		scriptedProbe{
			probe.Invalid, probe.Rejected, probe.Rejected, &faulted, &calls,
		},
	)

	result, err := new(skipClock).engine(&scriptedInjector{
		faulted: &faulted, confirmErr: refused,
	}).Run(t.Context(), run)

	if !errors.Is(err, refused) {
		t.Fatalf("err = %v", err)
	}
	if !hasReason(result.Verdict, refused.Error()) {
		t.Fatalf(
			"the record says that the run is void and not why: %v",
			result.Verdict.Reasons,
		)
	}
}
