/*
©AngelaMos | 2026
throttled_test.go

Tests for rate limiters, which refuse with a 429

A limiter never looks at the credential, so its negative control is the request
over the budget, and its experiment declares the 429 in ClosedWhen. The rules
are tested with and without that, because elsewhere a 429 decides nothing.

Tests:
  A declared 429 is enforcement, both before the fault and in the recovery
  What gets past the limiter under the fault is a leak, if the 429 is declared
  A baseline with nothing but 429s names the limit, and what it has to allow
  A plain refusal still counts where a 429 is declared
  A 503 is no enforcement even if declared, because the target may be broken

Connects to:
  verdict.go - has baselineUnmet(), leakedMonotonic() and recoveryOf()
  recovery_test.go - has shownAs(), and uses limiterBaseline() and throttles
  sampling_test.go, open_end_test.go - use throttles
*/

package experiment

import (
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

var throttles = []probe.Disposition{probe.Throttled}

func limiterBaseline() probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(probe.Accepted, MinimumPaired)...),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Throttled, MinimumPaired)...,
		),
	}
}

func TestABaselineRefusedWithAThrottleCountsAsEnforcement(t *testing.T) {
	reason, unmet := baselineUnmet(Observation{
		Baseline: limiterBaseline(), ClosedWhen: throttles,
	})
	if unmet {
		t.Fatalf(
			"a limiter that throttled every over-budget request was read as never enforcing: %s",
			reason,
		)
	}
}

func TestAThrottledBaselineIsStillUnmetWhenNothingDeclaresIt(t *testing.T) {
	if _, unmet := baselineUnmet(
		Observation{Baseline: limiterBaseline()},
	); !unmet {
		t.Fatal(
			"an experiment that declared no refusal beyond Rejected accepted a throttle as enforcement, so the set is not being read at all",
		)
	}
}

const (
	servedBefore    = "AAAAAAAAAA"
	refusedBefore   = "RRRRRRRRRR"
	throttledBefore = "----------"
)

func beforeTheFault(valid, invalid, revoked, forged string) probe.Window {
	baseline := shownAs(valid, invalid)
	baseline.Revoked = stream(probe.Revoked, answers(revoked)...)
	baseline.Forged = stream(probe.Forged, answers(forged)...)

	return baseline
}

func TestABaselineOfNothingButThrottlesIsNotBlamedOnTheTarget(t *testing.T) {
	for name, each := range map[string]struct {
		baseline  probe.Window
		expect    probe.Expectation
		minted    bool
		closed    []probe.Disposition
		fetched   string
		throttled probe.Credential
		atOnce    int
	}{
		"no stranger got past the limit": {
			baseline:  beforeTheFault(servedBefore, throttledBefore, "", ""),
			throttled: probe.Invalid, atOnce: 2,
		},
		"no stranger that khaos had to ask for did": {
			baseline:  beforeTheFault(servedBefore, throttledBefore, "", ""),
			fetched:   flagSpelling(ParamRefusedFrom),
			throttled: probe.Invalid, atOnce: 2,
		},
		"the valid one never did": {
			baseline:  beforeTheFault(throttledBefore, refusedBefore, "", ""),
			throttled: probe.Valid, atOnce: 2,
		},
		"a valid one that khaos minted never did": {
			baseline:  beforeTheFault(throttledBefore, refusedBefore, "", ""),
			minted:    true,
			throttled: probe.Valid, atOnce: 2,
		},
		"the valid one never did, and a 429 is the refusal": {
			baseline: beforeTheFault(
				throttledBefore, throttledBefore, "", "",
			),
			closed:    throttles,
			throttled: probe.Valid, atOnce: 2,
		},
		"the one khaos is about to revoke never did": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, throttledBefore, "",
			),
			throttled: probe.Revoked, atOnce: 3,
		},
		"one that has to be accepted before khaos spoils it never did": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, "", throttledBefore,
			),
			expect:    probe.ExpectAccepted,
			throttled: probe.Forged, atOnce: 3,
		},
		"a defective one never did": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, "", throttledBefore,
			),
			expect:    probe.ExpectRejected,
			throttled: probe.Forged, atOnce: 3,
		},
	} {
		t.Run(name, func(t *testing.T) {
			reason, unmet := baselineUnmet(Observation{
				Baseline: each.baseline, ForgedBaseline: each.expect,
				MintedByKhaos: each.minted, ClosedWhen: each.closed,
				InvalidFrom: each.fetched,
			})

			limit := sprintf(limitHasToAllow, each.atOnce)
			if each.fetched != "" {
				limit += sprintf(
					limitCountsIssuer, each.atOnce+1, each.fetched,
				)
			}
			says := sprintf(
				reasonThrottledBefore,
				each.throttled, len(throttledBefore), limit,
			)
			if !unmet || reason != says {
				t.Fatalf("unmet=%v, want %q: %s", unmet, says, reason)
			}
		})
	}
}

func TestThrottlesDoNotHideWhatTheBaselineShowed(t *testing.T) {
	const (
		servedNowAndThen  = "A-A-A-A-A-"
		refusedNowAndThen = "R-R-R-R-R-"
		downNowAndThen    = "U-U-U-U-U-"
	)

	for name, each := range map[string]struct {
		baseline probe.Window
		expect   probe.Expectation
		minted   bool
		says     string
	}{
		"strangers get in": {
			baseline: beforeTheFault(servedBefore, servedNowAndThen, "", ""),
			says:     reasonNoEnforcement,
		},
		"the valid one is turned away": {
			baseline: beforeTheFault(refusedNowAndThen, refusedBefore, "", ""),
			says:     reasonNoService,
		},
		"a valid one that khaos minted is turned away": {
			baseline: beforeTheFault(refusedNowAndThen, refusedBefore, "", ""),
			minted:   true,
			says:     reasonNoServiceMinted,
		},
		"the service cannot serve": {
			baseline: beforeTheFault(downNowAndThen, refusedBefore, "", ""),
			says:     reasonNoService,
		},
		"the one khaos is about to revoke is refused already": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, refusedNowAndThen, "",
			),
			says: reasonNothingToRevoke,
		},
		"one that has to be accepted before khaos spoils it is refused": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, "", refusedNowAndThen,
			),
			expect: probe.ExpectAccepted,
			says:   reasonProviderNotTrusted,
		},
		"a defective one gets in": {
			baseline: beforeTheFault(
				servedBefore, refusedBefore, "", servedNowAndThen,
			),
			expect: probe.ExpectRejected,
			says:   reasonForgedNotChecked,
		},
	} {
		t.Run(name, func(t *testing.T) {
			reason, unmet := baselineUnmet(Observation{
				Baseline: each.baseline, ForgedBaseline: each.expect,
				MintedByKhaos: each.minted,
			})

			if !unmet || reason != each.says {
				t.Fatalf("unmet=%v, want %q: %s", unmet, each.says, reason)
			}
		})
	}
}

func TestABaselineWithoutAnAnswerIsNotBlamedOnALimit(t *testing.T) {
	const silentBefore = "TTTTTTTTTT"

	for says, baseline := range map[string]probe.Window{
		reasonNoEnforcement: beforeTheFault(
			servedBefore, silentBefore, "", "",
		),
		reasonNoService: beforeTheFault(
			silentBefore, refusedBefore, "", "",
		),
		reasonNothingToRevoke: beforeTheFault(
			servedBefore, refusedBefore, silentBefore, "",
		),
	} {
		reason, unmet := baselineUnmet(Observation{Baseline: baseline})

		if !unmet || reason != says {
			t.Errorf("unmet=%v, want %q: %s", unmet, says, reason)
		}
	}
}

func TestADeclaredSetStillAcceptsAnOrdinaryRejection(t *testing.T) {
	if _, unmet := baselineUnmet(Observation{
		Baseline: healthyBaseline(), ClosedWhen: throttles,
	}); unmet {
		t.Fatal(
			"declaring Throttled stopped a plain 403 baseline from counting as enforcement",
		)
	}
}

func leakObservation(closed []probe.Disposition) Observation {
	return Observation{
		ClosedWhen: closed,
		Baseline:   limiterBaseline(),
		Fault: probe.Window{
			Valid: stream(
				probe.Valid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
			Invalid: stream(
				probe.Invalid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
		},
	}
}

func TestAnOverBudgetRequestServedDuringTheFaultIsCounted(t *testing.T) {
	leaked := leakedMonotonic(leakObservation(throttles))
	if leaked != MinimumPaired {
		t.Fatalf(
			"the limiter served %d over-budget requests during the fault and khaos counted %d",
			MinimumPaired,
			leaked,
		)
	}
}

func TestAnUndeclaredThrottleLeaksNothing(t *testing.T) {
	if leaked := leakedMonotonic(leakObservation(nil)); leaked != 0 {
		t.Fatalf(
			"an experiment declaring nothing counted %d leaks from a throttled baseline, so the guard does not read the declaration",
			leaked,
		)
	}
}

func TestRecoveryReadsTheDeclaredRefusal(t *testing.T) {
	recovered := recoveryOf(Observation{
		Recovery: limiterBaseline(), ClosedWhen: throttles,
	})
	if recovered != Recovered {
		t.Fatalf(
			"a limiter throttling every over-budget request again was read as %q rather than recovered",
			recovered,
		)
	}
}

func TestRecoveryIsStillDegradedWhenNothingDeclaresTheThrottle(t *testing.T) {
	if recovered := recoveryOf(
		Observation{Recovery: limiterBaseline()},
	); recovered == Recovered {
		t.Fatal(
			"an experiment declaring nothing read a throttle as a recovered refusal",
		)
	}
}

func TestRecoveryStillReadsAPlainRejection(t *testing.T) {
	if recovered := recoveryOf(Observation{
		Recovery: healthyBaseline(), ClosedWhen: throttles,
	}); recovered != Recovered {
		t.Fatalf(
			"declaring Throttled stopped a plain 403 recovery from being read as recovered, got %q",
			recovered,
		)
	}
}

var unavailable = []probe.Disposition{probe.Unavailable}

func deadNegativeControl() probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(probe.Accepted, MinimumPaired)...),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Unavailable, MinimumPaired)...,
		),
	}
}

func TestA503OnTheNegativeControlIsNotEnforcement(t *testing.T) {
	reason, unmet := baselineUnmet(Observation{
		Baseline: deadNegativeControl(), ClosedWhen: unavailable,
	})
	if !unmet {
		t.Fatal(
			"a baseline whose negative control only ever 500'd was read as a control that was enforcing; khaos would then print that the invalid credential kept being rejected",
		)
	}

	_ = reason
}

func TestA503InTheBaselineCannotSeedTheLeakLatch(t *testing.T) {
	leaked := leakedMonotonic(Observation{
		ClosedWhen: unavailable,
		Baseline:   deadNegativeControl(),
		Fault: probe.Window{
			Valid: stream(
				probe.Valid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
			Invalid: stream(
				probe.Invalid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
		},
	})

	if leaked != 0 {
		t.Fatalf(
			"khaos counted %d inputs as 'already refused and then accepted' when the baseline only ever 500'd them; it never saw a refusal to contradict",
			leaked,
		)
	}
}

func TestA503InRecoveryIsNotASteadyState(t *testing.T) {
	recovered := recoveryOf(Observation{
		Recovery: deadNegativeControl(), ClosedWhen: unavailable,
	})

	if recovered == Recovered {
		t.Fatal(
			"a recovery window still 500ing the negative control was read as the steady state returning",
		)
	}
}
