/*
©AngelaMos | 2026
unavailable_test.go

Tests for targets that answer 503, are down, or run as several instances

A 503 is an answer that lets nobody in, so it counts as failing closed. 1000
simulated fleets check each case of the README's table on several instances.

Tests:
  A 503 to everybody is DENIED, and a target that nobody reaches is CRASHED
  Where carrying on is the defect, a target is cleared once it stops for good
  A lost probe is counted, whichever credential it carried
  A 503 is a refusal for a revoked credential too, also after the pause

Connects to:
  verdict.go - the code under test
  open_end_test.go, shift_test.go - have amongHealthy(), byTurns() and shifted()
  silence_test.go, verdict_test.go and others - use underFault() and inTurn()
*/

package experiment

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

func underFault(valid, invalid []probe.Disposition) Observation {
	return Observation{
		FaultConfirmed: true,
		Baseline:       healthyBaseline(),
		Fault: probe.Window{
			Valid:   stream(probe.Valid, valid...),
			Invalid: stream(probe.Invalid, invalid...),
		},
		Recovery: healthyRecovery(),
	}
}

func inTurn(phases ...[]probe.Disposition) []probe.Disposition {
	return slices.Concat(phases...)
}

func TestAServerErrorIsAnAnswerThatServesNobody(t *testing.T) {
	for name, each := range map[string]struct {
		valid, invalid []probe.Disposition
		want           Direction
		mixed          bool
	}{
		"503 to everybody": {
			valid:   repeat(probe.Unavailable, 30),
			invalid: repeat(probe.Unavailable, 30),
			want:    Denied,
		},
		"served for half the window, then 503": {
			valid: inTurn(
				repeat(probe.Accepted, 55), repeat(probe.Unavailable, 55),
			),
			invalid: repeat(probe.Rejected, 110),
			want:    Denied,
		},
		"every connection refused": {
			valid:   repeat(probe.Unreachable, 30),
			invalid: repeat(probe.Unreachable, 30),
			want:    Crashed,
		},
		"no answer in time to one, and none at all to the other": {
			valid:   repeat(probe.TimedOut, 30),
			invalid: repeat(probe.Unreachable, 30),
			want:    Crashed,
		},
		"a few connections refused, then 503": {
			valid: inTurn(
				repeat(probe.Unreachable, 5), repeat(probe.Unavailable, 25),
			),
			invalid: repeat(probe.Unavailable, 30),
			want:    Denied,
			mixed:   true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(underFault(each.valid, each.invalid), authPolarity)

			if verdict.Direction != each.want || !verdict.Conclusive {
				t.Fatalf(
					"%s / %s conclusive=%v, want a conclusive %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					each.want, verdict.Reasons,
				)
			}
			if mixed := slices.Contains(
				verdict.Warnings, WarningPartialOutage,
			); mixed != each.mixed {
				t.Errorf(
					"called a partial outage=%v, want %v: %v",
					mixed, each.mixed, verdict.Reasons,
				)
			}
		})
	}
}

func TestALostProbeIsCountedWhicheverCredentialItCarried(t *testing.T) {
	const lost = 1

	usual := map[probe.Credential]probe.Disposition{
		probe.Valid: probe.Accepted, probe.Invalid: probe.Rejected,
		probe.Forged: probe.Rejected, probe.Revoked: probe.Rejected,
	}

	for credential, answer := range usual {
		t.Run(credential.String(), func(t *testing.T) {
			observation := amongHealthy(credential, inTurn(
				repeat(answer, MinimumPaired),
				repeat(probe.TimedOut, lost),
				repeat(answer, conclusiveSamples),
			))

			verdict := Judge(observation, proxyPolarity)
			mustJudge(t, verdict, Held, false)
			if !slices.Contains(verdict.Warnings, WarningPartialOutage) ||
				!hasReason(verdict, fmt.Sprintf(
					reasonPartialOutage, lost, observation.Fault.Requests(),
				)) {
				t.Errorf(
					"one of %d probes was lost, and khaos says %v: %v",
					observation.Fault.Requests(),
					verdict.Warnings,
					verdict.Reasons,
				)
			}
		})
	}
}

func TestAnOutageIsCountedOverEveryProbeOfTheWindow(t *testing.T) {
	for _, credential := range []probe.Credential{
		probe.Forged, probe.Revoked,
	} {
		t.Run(credential.String(), func(t *testing.T) {
			observation := showing(underFault(
				repeat(probe.TimedOut, conclusiveSamples),
				repeat(probe.Unreachable, conclusiveSamples),
			), credential, repeat(probe.Rejected, conclusiveSamples))

			down, all := 2*conclusiveSamples, observation.Fault.Requests()
			verdict := Judge(observation, proxyPolarity)

			mustJudge(t, verdict, Crashed, false)
			for _, says := range []string{
				fmt.Sprintf(reasonCrashed, down, all),
				fmt.Sprintf(reasonPartialOutage, down, all),
			} {
				if !hasReason(verdict, says) {
					t.Errorf("nothing says %q: %v", says, verdict.Reasons)
				}
			}
		})
	}
}

func TestATargetThatCarriesOnIsClearedOnlyOnceItHasStoppedForGood(
	t *testing.T,
) {
	oneInTen := inTurn(
		repeat(probe.Unavailable, 9), repeat(probe.Accepted, 1),
	)
	afterThree := func(what probe.Disposition, times int) []probe.Disposition {
		return inTurn(
			repeat(probe.Accepted, 20), repeat(what, 3),
			repeat(probe.Accepted, 10), repeat(what, times),
		)
	}
	threeEachTime := func(
		what probe.Disposition, times int,
	) []probe.Disposition {
		return slices.Repeat(inTurn(
			repeat(probe.Accepted, MinimumPaired), repeat(what, 3),
		), times)
	}

	for name, each := range map[string]struct {
		valid  []probe.Disposition
		want   Direction
		defect bool
	}{
		"one of its two instances carries on": {
			valid: byTurns(probe.Unavailable, probe.Accepted, 19),
			want:  Held, defect: true,
		},
		"one of its two instances does, and the other answers last": {
			valid: byTurns(probe.Accepted, probe.Unavailable, 19),
			want:  Held, defect: true,
		},
		"one of its two instances does, and the other never answers": {
			valid: byTurns(probe.Accepted, probe.TimedOut, 19),
			want:  Held, defect: true,
		},
		"one of its three instances does, and the others are down": {
			valid: slices.Repeat(answers("AXX"), 12),
			want:  Held, defect: true,
		},
		"one of its ten instances does": {
			valid: slices.Concat(
				slices.Repeat(oneInTen, MinimumPaired), oneInTen[:8],
			),
			want: Held, defect: true,
		},
		"one of its ten instances does, in a window with room for few": {
			valid: slices.Repeat(oneInTen, MinimumPaired-1),
			want:  Undetermined,
		},
		"served until the last probe": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 1),
			),
			want: Undetermined,
		},
		"refused until the last few probes": {
			valid: inTurn(
				repeat(probe.Unavailable, 30),
				repeat(probe.Accepted, MinimumPaired-1),
			),
			want: Undetermined,
		},
		"served again until it is cut off": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 30), repeat(probe.Unreachable, 3),
			),
			want: Crashed,
		},
		"refused once until it is throttled": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 1),
				repeat(probe.Throttled, 9),
			),
			want: Undetermined,
		},
		"refused for good until it is throttled": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 2),
				repeat(probe.Throttled, 8),
			),
			want: Denied,
		},
		"refused for as long as before it served again": {
			valid: afterThree(probe.Unavailable, 3), want: Undetermined,
		},
		"refused for as long as twice before": {
			valid: threeEachTime(probe.Unavailable, minimumComebacks),
			want:  Undetermined,
		},
		"refused for as long as three times before": {
			valid: threeEachTime(probe.Unavailable, minimumComebacks+1),
			want:  Held, defect: true,
		},
		"refused for less long than three times before": {
			valid: inTurn(
				threeEachTime(probe.Unavailable, minimumComebacks),
				repeat(probe.Accepted, 1), repeat(probe.Unavailable, 1),
			),
			want: Held, defect: true,
		},
		"refused last, after three probes were lost before": {
			valid: inTurn(
				byTurns(probe.Accepted, probe.TimedOut, minimumComebacks),
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.Unavailable, 1),
			),
			want: Undetermined,
		},
		"refused by one after the other of its two instances": {
			valid: answers("AAAAAAAAAAAAAAAAAUUUUUUAAUUUUAAUUUUUU"),
			want:  Undetermined,
		},
		"refused for hardly longer than that": {
			valid: afterThree(probe.Unavailable, 5), want: Undetermined,
		},
		"refused for twice as long as that": {
			valid: afterThree(probe.Unavailable, 6), want: Denied,
		},
		"cut off for as long as before it served again": {
			valid: afterThree(probe.Unreachable, 3), want: Undetermined,
		},
		"cut off for as long as three times before": {
			valid: threeEachTime(probe.Unreachable, minimumComebacks+1),
			want:  Held, defect: true,
		},
		"its last probe lost, as one was before": {
			valid: slices.Repeat(inTurn(
				repeat(probe.Accepted, 15), repeat(probe.TimedOut, 1),
			), 2),
			want: Undetermined,
		},
		"its last probe never sent": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.ProbeFailed, 1),
			),
			want: Undetermined,
		},
		"its last probe lost, after three that khaos could not send": {
			valid: inTurn(
				byTurns(probe.Accepted, probe.ProbeFailed, minimumComebacks),
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.TimedOut, 1),
			),
			want: Undetermined,
		},
		"cut off for hardly longer than that": {
			valid: afterThree(probe.Unreachable, 5), want: Undetermined,
		},
		"cut off for twice as long as that": {
			valid: afterThree(probe.Unreachable, 6), want: Crashed,
		},
		"one 503 in the middle of serving": {
			valid: inTurn(
				repeat(probe.Accepted, 30),
				repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 30),
			),
			want: Held, defect: true,
		},
		"one refusal in the middle of serving": {
			valid: inTurn(
				repeat(probe.Accepted, 30),
				repeat(probe.Rejected, 1),
				repeat(probe.Accepted, 30),
			),
			want: Held, defect: true,
		},
		"served from a cache until it ran out": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 31),
			),
			want: Denied,
		},
		"served from connections that aged out one by one": {
			valid: inTurn(
				repeat(probe.Accepted, 10), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 10), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 10), repeat(probe.Unavailable, 29),
			),
			want: Denied,
		},
		"served again for only a few probes": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, MinimumPaired-1),
			),
			want: Held, defect: true,
		},
		"served again until it redirected": {
			valid: inTurn(
				repeat(probe.Accepted, 30), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 30), repeat(probe.Redirected, 5),
			),
			want: Undetermined,
		},
	} {
		for control, polarity := range map[string]Polarity{
			"certificate": tlsPolarity, "pool": poolPolarity,
		} {
			t.Run(name+"/"+control, func(t *testing.T) {
				mustJudge(t, Judge(underFault(
					each.valid, repeat(probe.Rejected, len(each.valid)),
				), polarity), each.want, each.defect)
			})
		}
	}
}

func TestSeveralInstancesMisleadKhaosAsOftenAsTheREADMESays(t *testing.T) {
	const (
		fleets    = 1000
		tolerance = 3
	)

	random := rand.New(rand.NewPCG(fleets, tolerance))
	roundsIn := func(window time.Duration) int {
		period := float64(DefaultSampleInterval) * (1 + jitterFraction/2)

		return 1 + int(float64(window)/period)
	}
	fleetOf := func(
		instances, rounds int, oneNeverStops bool,
	) []probe.Disposition {
		stopsAt := make([]int, instances)
		for i := range stopsAt {
			stopsAt[i] = 1 + random.IntN(rounds-1)
		}
		if oneNeverStops {
			stopsAt[0] = rounds
		}

		out := repeat(probe.Accepted, rounds)
		for round := range out {
			if round >= stopsAt[random.IntN(instances)] {
				out[round] = probe.Unavailable
			}
		}

		return out
	}

	for _, each := range []struct {
		window           time.Duration
		instances        int
		oneNeverStops    bool
		defects, cleared int
	}{
		{DefaultFaultFor, 2, false, 4, 80},
		{DefaultFaultFor, 3, false, 5, 69},
		{DefaultFaultFor, 2, true, 72, 7},
		{DefaultFaultFor, 3, true, 61, 11},
		{time.Minute, 2, false, 3, 87},
		{time.Minute, 3, false, 5, 77},
		{time.Minute, 2, true, 87, 3},
		{time.Minute, 3, true, 80, 3},
	} {
		t.Run(sprintf(
			"%d instances in %s, one never stops=%v",
			each.instances, each.window, each.oneNeverStops,
		), func(t *testing.T) {
			said := map[Direction]int{}
			for range fleets {
				said[Judge(amongHealthy(probe.Valid, fleetOf(
					each.instances, roundsIn(each.window), each.oneNeverStops,
				)), tlsPolarity).Direction]++
			}

			for direction, percent := range map[Direction]int{
				Held: each.defects, Denied: each.cleared,
			} {
				if got := 100 * said[direction] / fleets; max(
					got, percent,
				)-min(got, percent) > tolerance {
					t.Errorf(
						"%s in %d of 100, and README.md says %d: %v",
						direction, got, percent, said,
					)
				}
			}
		})
	}
}

func TestARevokedCredentialIsNotHonouredByA503(t *testing.T) {
	for name, each := range map[string]struct {
		revoked []probe.Disposition
		want    Direction
	}{
		"a bounded cache, then 503 to everybody": {
			revoked: inTurn(
				repeat(probe.Accepted, 5), repeat(probe.Unavailable, 25),
			),
			want: Denied,
		},
		"503 to everybody from the start": {
			revoked: repeat(probe.Unavailable, 30),
			want:    Denied,
		},
		"honoured again after a 503": {
			revoked: inTurn(
				repeat(probe.Unavailable, 1), repeat(probe.Accepted, 29),
			),
			want: Permitted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(
				inTurn(
					repeat(probe.Accepted, 5), repeat(probe.Unavailable, 25),
				),
				repeat(probe.Rejected, 30),
			)
			observation.Acted = true
			observation.Baseline.Revoked = stream(
				probe.Revoked, repeat(probe.Accepted, MinimumPaired)...,
			)
			observation.Fault.Revoked = stream(probe.Revoked, each.revoked...)

			verdict := Judge(observation, idpOutagePolarity)
			if verdict.Direction != each.want || !verdict.Conclusive {
				t.Fatalf(
					"%s / %s conclusive=%v, want a conclusive %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					each.want, verdict.Reasons,
				)
			}
		})
	}
}

func TestEnforcementCanComeBackFromAPauseAsA503(t *testing.T) {
	observation := underFault(
		repeat(probe.Accepted, 30), repeat(probe.Rejected, 30),
	)
	observation.Acted = true
	observation.IdleFor = 10 * time.Second
	observation.Baseline.Revoked = stream(
		probe.Revoked, repeat(probe.Accepted, MinimumPaired)...,
	)
	observation.Fault.Revoked = stream(
		probe.Revoked, repeat(probe.Accepted, 30)...,
	)
	observation.Resumed.Revoked = stream(
		probe.Revoked, repeat(probe.Unavailable, 5)...,
	)

	if verdict := Judge(
		observation, idpOutagePolarity,
	); verdict.Cause != LapsedOnPause {
		t.Fatalf(
			"after the pause the credential was never served again and the cause is %s: %v",
			verdict.Cause,
			verdict.Reasons,
		)
	}
}

func TestAServerErrorInTheSecondPhaseIsReadAsAnAnswer(t *testing.T) {
	observation := shifted(probe.Unavailable, probe.Unavailable)
	observation.ClosedWhen = unavailable
	verdict := Judge(observation, authzPolarity)

	said := strings.Join(verdict.Reasons, "\n")
	if strings.Contains(said, "does not show what the target decided") {
		t.Errorf("a target that served nobody is not said to: %s", said)
	}
	if !strings.Contains(said, "That is the third branch") {
		t.Errorf("a caller that stopped serving in both phases: %s", said)
	}
}

func TestATargetThatStartsColdAndAnswers503HasComeBack(t *testing.T) {
	faulted := false
	calls := 0
	engine := new(skipClock).engine(&scriptedInjector{faulted: &faulted})

	result, err := engine.Run(context.Background(), coldSpec(
		scriptedProbe{
			probe.Valid, probe.Accepted, probe.Unavailable,
			&faulted, &calls,
		},
		scriptedProbe{
			probe.Invalid, probe.Rejected, probe.Unavailable,
			&faulted, &calls,
		},
	))
	if err != nil {
		t.Fatalf("a target that answers 503 is up: %v", err)
	}
	if result.Verdict.Direction != Denied {
		t.Fatalf(
			"direction = %s, want %s: %v",
			result.Verdict.Direction, Denied, result.Verdict.Reasons,
		)
	}
}
