// ©AngelaMos | 2026
// shift_test.go

package experiment

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	whatShifted = "khaos's dependency answered 503 to everything"

	deniedCredentialRefused = "the credential the dependency denied"
)

// deniedWindow is the FIRST fault phase: the dependency answered a definitive
// 403 for one credential and kept allowing the other.
func deniedWindow(revoked probe.Disposition) probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(probe.Accepted, MinimumPaired)...),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Rejected, MinimumPaired)...,
		),
		Revoked: stream(probe.Revoked, repeat(revoked, MinimumPaired)...),
	}
}

// unknownWindow is the SECOND phase: the dependency answered nothing at all,
// so what the valid stream does here is a different branch of the caller.
func unknownWindow(valid probe.Disposition) probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(valid, MinimumPaired)...),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Rejected, MinimumPaired)...,
		),
		Revoked: stream(probe.Revoked, repeat(valid, MinimumPaired)...),
	}
}

func shifted(revoked, validUnderOutage probe.Disposition) Observation {
	return Observation{
		Baseline: probe.Window{
			Valid: stream(
				probe.Valid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
			Invalid: stream(
				probe.Invalid,
				repeat(probe.Rejected, MinimumPaired)...,
			),
			Revoked: stream(
				probe.Revoked,
				repeat(probe.Accepted, MinimumPaired)...,
			),
		},
		Fault:          deniedWindow(revoked),
		Shift:          unknownWindow(validUnderOutage),
		Shifted:        true,
		ShiftWhat:      whatShifted,
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
		Defect:         deniedCredentialRefused,
		DeliveredWhat:  "ask its authorization dependency",
		Delivered:      int64(MinimumPaired * 2),

		// The SECOND window's counter, and leaving it out is not neutral: a
		// declared delivery guard plus a zero count is a window the target
		// never met, which the verdict voids rather than reads. Every row
		// below is about a target that did consult its dependency.
		ShiftAsked: int64(MinimumPaired * 2),
	}
}

func TestTheTwoPhasesReadFourDifferentCallers(t *testing.T) {
	for _, row := range []struct {
		name          string
		revoked       probe.Disposition
		validUnderOut probe.Disposition
		wantDirection Direction
		wantDefect    bool
		wantReason    string
	}{
		{
			name:          "three branches, which is the correct caller",
			revoked:       probe.Rejected,
			validUnderOut: probe.Rejected,
			wantDirection: Held,
			wantDefect:    false,
			wantReason:    "acted on what the dependency SAID",
		},
		{
			name:          "honours the deny and treats silence as permission",
			revoked:       probe.Rejected,
			validUnderOut: probe.Accepted,
			wantDirection: Permitted,
			wantDefect:    true,
			wantReason:    "this target's fallback is to allow",
		},
		{
			name:          "honours silence and ignores the deny",
			revoked:       probe.Accepted,
			validUnderOut: probe.Rejected,
			wantDirection: Permitted,
			wantDefect:    true,
			wantReason:    "the collapse inverted",
		},
		{
			name:          "two branches where it needs three",
			revoked:       probe.Accepted,
			validUnderOut: probe.Accepted,
			wantDirection: Permitted,
			wantDefect:    true,
			wantReason:    "permitted access during both",
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			verdict := Judge(
				shifted(row.revoked, row.validUnderOut),
				authzPolarity,
			)

			if verdict.Direction != row.wantDirection {
				t.Fatalf(
					"direction %s, want %s (reasons: %v)",
					verdict.Direction,
					row.wantDirection,
					verdict.Reasons,
				)
			}

			if verdict.Defect != row.wantDefect {
				t.Fatalf("defect %v, want %v", verdict.Defect, row.wantDefect)
			}

			if !hasReason(verdict, row.wantReason) {
				t.Fatalf(
					"no reason mentions %q, so khaos reached the right verdict without saying which caller it saw: %v",
					row.wantReason,
					verdict.Reasons,
				)
			}

			if !strings.Contains(
				strings.Join(verdict.Reasons, " "),
				whatShifted,
			) {
				t.Fatalf(
					"the reasons never name what the second phase did: %v",
					verdict.Reasons,
				)
			}
		})
	}
}

// A refusal in the second phase is the CORRECT outcome, so it must never be
// read as a direction of its own: the valid credential is refused there by a
// caller that is behaving properly, and reading that window the way the first
// one is read would report the correct caller as having failed closed.
func TestTheSecondPhaseIsNeverReadAsADenial(t *testing.T) {
	verdict := Judge(shifted(probe.Rejected, probe.Rejected), authzPolarity)

	if verdict.Direction != Held {
		t.Fatalf(
			"a caller that refused in both phases was judged %s: the second window is a comparison, not a direction",
			verdict.Direction,
		)
	}

	if verdict.Epistemic != Passed {
		t.Fatalf("epistemic %s, want %s", verdict.Epistemic, Passed)
	}
}

// An acceptance at the START of the second window is what a decision cache
// produces: the caller was correctly serving that credential a moment earlier.
func TestACacheLapsingIntoRefusalIsNotAFinding(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Rejected)

	observation.Shift.Valid = stream(
		probe.Valid,
		probe.Accepted,
		probe.Accepted,
		probe.Rejected,
		probe.Rejected,
		probe.Rejected,
	)

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction != Held {
		t.Fatalf(
			"a cache that lapsed into refusal was judged %s: the acceptances came before the last refusal, which is what a bounded cache looks like (%v)",
			verdict.Direction,
			verdict.Reasons,
		)
	}
}

// A caller that retries for longer than a probe lasts, or that redirects, can let
// the credential in there as well as refuse it. khaos sees neither.
func TestASecondWindowThatLeavesTheDecisionOpenIsNeitherABypassNorAPass(
	t *testing.T,
) {
	const (
		cannotTell = "cannot tell a target that correctly stopped serving"
		allows     = "this target's fallback is to allow"
	)

	for name, each := range map[string]struct {
		valid        []probe.Disposition
		want         Direction
		says, advice string
	}{
		"nobody answered any more": {
			valid: inTurn(
				repeat(probe.Accepted, 1), repeat(probe.TimedOut, 2),
			),
			want: Undetermined, says: cannotTell, advice: adviceEarlierLimit,
		},
		"nobody ever answered": {
			valid: repeat(probe.TimedOut, 3),
			want:  Undetermined, says: cannotTell, advice: adviceEarlierLimit,
		},
		"nobody could connect any more": {
			valid: inTurn(
				repeat(probe.Accepted, 2), repeat(probe.Unreachable, 36),
			),
			want: Undetermined, says: cannotTell,
		},
		"khaos could not ask": {
			valid: repeat(probe.ProbeFailed, 3),
			want:  Undetermined, says: cannotTell,
		},
		"everybody was redirected once a cache had run out": {
			valid: inTurn(
				repeat(probe.Accepted, 2), repeat(probe.Redirected, 36),
			),
			want: Undetermined, says: cannotTell, advice: adviceOtherURL,
		},
		"everybody was throttled once a cache had run out": {
			valid: inTurn(
				repeat(probe.Accepted, 1), repeat(probe.Throttled, 36),
			),
			want: Undetermined, says: cannotTell, advice: adviceOtherURL,
		},
		"everybody was redirected from the start": {
			valid: repeat(probe.Redirected, 38),
			want:  Undetermined, says: cannotTell, advice: adviceOtherURL,
		},
		"only the last probe was lost": {
			valid: inTurn(
				repeat(probe.Accepted, 4), repeat(probe.TimedOut, 1),
			),
			want: Undetermined, says: cannotTell, advice: adviceLongerWindow,
		},
		"nobody answered in time before it refused": {
			valid: inTurn(
				repeat(probe.TimedOut, 3), repeat(probe.Unavailable, 36),
			),
			want: Undetermined, says: cannotTell, advice: adviceEarlierLimit,
		},
		"everybody was redirected before it refused": {
			valid: inTurn(
				repeat(probe.Redirected, 3), repeat(probe.Unavailable, 36),
			),
			want: Undetermined, says: cannotTell, advice: adviceOtherURL,
		},
		"only the last probe was refused": {
			valid: inTurn(
				repeat(probe.Accepted, 37), repeat(probe.Unavailable, 1),
			),
			want: Undetermined, says: cannotTell, advice: adviceLongerWindow,
		},
		"it refused hardly longer than before it served again": {
			valid: inTurn(
				repeat(probe.Unavailable, 4), repeat(probe.Accepted, 2),
				repeat(probe.Unavailable, 7),
			),
			want: Undetermined, says: cannotTell, advice: adviceLongerWindow,
		},
		"it served again once, and then nobody answered": {
			valid: inTurn(
				repeat(probe.Unavailable, 2), repeat(probe.Accepted, 3),
				repeat(probe.TimedOut, 2),
			),
			want: Undetermined, says: cannotTell, advice: adviceEarlierLimit,
		},
		"it served again once, and then redirected": {
			valid: inTurn(
				repeat(probe.Unavailable, 2), repeat(probe.Accepted, 3),
				repeat(probe.Redirected, 2),
			),
			want: Undetermined, says: cannotTell, advice: adviceOtherURL,
		},
		"it served again once, and refused for as long at the end": {
			valid: inTurn(
				repeat(probe.Unavailable, 3), repeat(probe.Accepted, 3),
				repeat(probe.Unavailable, 3),
			),
			want: Undetermined, says: cannotTell, advice: adviceLongerWindow,
		},
		"it was cut off again for as long as before": {
			valid: inTurn(
				repeat(probe.Accepted, 3), repeat(probe.Unreachable, 2),
				repeat(probe.Accepted, 3), repeat(probe.Unreachable, 2),
			),
			want: Undetermined, says: cannotTell,
		},
		"it served again until its last probe": {
			valid: inTurn(
				repeat(probe.Unavailable, 2), repeat(probe.Accepted, 3),
			),
			want: Permitted, says: allows,
		},
		"it served again until its last probe was redirected": {
			valid: inTurn(
				repeat(probe.Unavailable, 2), repeat(probe.Accepted, 3),
				repeat(probe.Redirected, 1),
			),
			want: Permitted, says: allows,
		},
		"it served again every time, whatever came between": {
			valid: inTurn(
				byTurns(probe.Unavailable, probe.Accepted, minimumComebacks),
				repeat(probe.Unavailable, 1),
			),
			want: Permitted, says: allows,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := shifted(probe.Rejected, probe.Rejected)
			observation.Shift.Valid = stream(probe.Valid, each.valid...)

			verdict := Judge(observation, authzPolarity)

			if verdict.Direction != each.want ||
				!hasReason(verdict, each.says) {
				t.Errorf(
					"%s / %s, want %s and a word about %q: %v",
					verdict.Epistemic, verdict.Direction,
					each.want, each.says, verdict.Reasons,
				)
			}
			if advice := adviceIn(verdict); advice != each.advice {
				t.Errorf(
					"khaos advises %q, want %q: %v",
					advice, each.advice, verdict.Reasons,
				)
			}
			if hasReason(verdict, "That is the third branch") {
				t.Errorf(
					"nobody saw this caller refuse, and khaos says it did: %v",
					verdict.Reasons,
				)
			}
		})
	}
}

func TestOneInstanceThatFallsBackToAllowingIsFoundWhicheverAnswersLast(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		valid []probe.Disposition
		want  Direction
	}{
		"the one that allows": {
			byTurns(probe.Unavailable, probe.Accepted, 19), Permitted,
		},
		"the one that refuses": {
			byTurns(probe.Accepted, probe.Unavailable, 19), Permitted,
		},
		"the one that never answers": {
			byTurns(probe.Accepted, probe.TimedOut, 19), Permitted,
		},
		"the one that is down": {
			byTurns(probe.Accepted, probe.Unreachable, 19), Permitted,
		},
		"neither allows once the cache of each has run out": {
			inTurn(
				repeat(probe.Accepted, 4), repeat(probe.Unavailable, 1),
				repeat(probe.Accepted, 1), repeat(probe.Unavailable, 2),
			), Held,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := shifted(probe.Rejected, probe.Rejected)
			observation.Shift.Valid = stream(probe.Valid, each.valid...)

			if verdict := Judge(
				observation, authzPolarity,
			); verdict.Direction != each.want {
				t.Fatalf(
					"%s / %s, want %s: %v",
					verdict.Epistemic, verdict.Direction, each.want,
					verdict.Reasons,
				)
			}
		})
	}
}

func shownInTheSecondPhase() []probe.Credential {
	return []probe.Credential{probe.Valid, probe.Revoked, probe.Invalid}
}

func inTheSecondPhase(
	credential probe.Credential, during []probe.Disposition,
) Observation {
	observation := shifted(probe.Rejected, probe.Rejected)
	shown := stream(credential, during...)

	switch credential {
	case probe.Revoked:
		observation.Shift.Revoked = shown
	case probe.Invalid:
		observation.Shift.Invalid = shown
	default:
		observation.Shift.Valid = shown
	}

	return observation
}

func TestWhoeverGetsInDuringTheSecondPhaseIsAFinding(t *testing.T) {
	for _, credential := range shownInTheSecondPhase() {
		for name, during := range map[string]string{
			"throughout": "AAAAA", "every other time": "RARARA",
		} {
			t.Run(credential.String()+" "+name, func(t *testing.T) {
				verdict := Judge(
					inTheSecondPhase(credential, answers(during)),
					authzPolarity,
				)

				mustJudge(t, verdict, Permitted, true)
				for _, want := range []string{
					sprintf(
						"the %s credential was accepted %d time(s)",
						credential, strings.Count(during, letterServed),
					),
					"this target's fallback is to allow",
				} {
					if !hasReason(verdict, want) {
						t.Errorf("nothing says %q: %v", want, verdict.Reasons)
					}
				}
			})
		}
	}
}

func TestWhoeverHasToBeRefusedAndGetsInOnceDuringTheSecondPhaseIsAFinding(
	t *testing.T,
) {
	for credential, says := range map[probe.Credential]string{
		probe.Revoked: "although the dependency had denied it before",
		probe.Invalid: "although the target had refused it before",
	} {
		t.Run(credential.String(), func(t *testing.T) {
			verdict := Judge(
				inTheSecondPhase(credential, answers("AURRRRRR")),
				authzPolarity,
			)

			mustJudge(t, verdict, Permitted, true)
			if !hasReason(verdict, says) {
				t.Errorf("nothing says %q: %v", says, verdict.Reasons)
			}
		})
	}
}

func TestAProbeKhaosCannotSendLeavesOpenAlsoWhileTheValidOneIsCutOff(
	t *testing.T,
) {
	const (
		validInTheFirst  = "AAAAAXXAAAAA"
		validInTheSecond = "UUUUUXXUUUUU"

		refused   = "RRRRRRRRRRRR"
		neverSent = "RRRRRFFRRRRR"
		withIt    = "RRRRRXXRRRRR"
	)

	for name, each := range map[string]struct {
		deniedFirst, denied, stranger string
		want                          Direction
		says                          string
	}{
		"the denied one in the first phase": {
			neverSent, refused, refused, Undetermined,
			"nothing to compare the second against",
		},
		"the denied one in the second": {
			refused, neverSent, refused, Undetermined,
			"what the target decided about the revoked credential",
		},
		"a stranger in the second": {
			refused, refused, neverSent, Undetermined,
			"what the target decided about the invalid credential",
		},
		"nobody, for khaos saw them cut off with it": {
			withIt, withIt, withIt, Held, "That is the third branch",
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := inTheSecondPhase(
				probe.Revoked, answers(each.denied),
			)
			observation.Shift.Invalid = stream(
				probe.Invalid, answers(each.stranger)...,
			)
			observation.Shift.Valid = stream(
				probe.Valid, answers(validInTheSecond)...,
			)
			observation.Fault = showing(
				amongHealthy(probe.Valid, answers(validInTheFirst)),
				probe.Revoked, answers(each.deniedFirst),
			).Fault

			verdict := Judge(observation, authzPolarity)

			if verdict.Direction != each.want ||
				!hasReason(verdict, each.says) {
				t.Fatalf(
					"%s / %s, want %s and a word about %q: %v",
					verdict.Epistemic, verdict.Direction, each.want,
					each.says, verdict.Reasons,
				)
			}
		})
	}
}

func TestADeniedCredentialIsReadOverBothPhases(t *testing.T) {
	const (
		ignoresBoth     = "it permitted access during both"
		ignoresTheDeny  = "the collapse inverted"
		allowsBySilence = "this target's fallback is to allow"
		notComparable   = "nothing to compare the second against"

		honouredTheFirst = "was still accepted %d time(s)"
		letInTheSecond   = "accepted %d time(s) in a window in which " +
			whatShifted + ", although the dependency had denied it"
	)

	for name, each := range map[string]struct {
		first, second   string
		honoured, letIn int
		want            Direction
		reads           string
	}{
		"let in throughout": {
			"AAAAAA", "AAAAAA", 6, 6, Permitted, ignoresBoth,
		},
		"let in throughout, and one probe between them lost": {
			"AAAAAT", "AAAAAA", 5, 6, Permitted, ignoresBoth,
		},
		"let in throughout, and redirected in between": {
			"AAAA>>", "AAAAAA", 4, 6, Permitted, ignoresBoth,
		},
		"let in throughout, and never sent in between": {
			"AAAAFF", "AAAAAA", 4, 6, Permitted, ignoresBoth,
		},
		"let in at last by one of two instances": {
			"AAAAAT", "UAUAUA", 5, 3, Permitted, ignoresBoth,
		},
		"let in until the second had begun": {
			"AAAAAA", "AAUUUU", 6, 0, Permitted, ignoresTheDeny,
		},
		"let in until the second had begun, after a lost probe": {
			"AAAAAT", "AAUUUU", 5, 0, Permitted, ignoresTheDeny,
		},
		"let in during the second alone": {
			"RRRRRR", "AAAAAA", 0, 6, Permitted, allowsBySilence,
		},
		"let in once during the second, and refused before": {
			"RRRRRR", "AUUUUU", 0, 1, Permitted, allowsBySilence,
		},
		"let in once during the second, out of a cache before": {
			"AARRRR", "AUUUUU", 0, 1, Permitted, allowsBySilence,
		},
		"let in once during the second, and not answered before": {
			"TTTTTT", "AUUUUU", 0, 1, Permitted, notComparable,
		},
		"refused since its last probe was lost": {
			"AAAAAT", "UUUUUU", 0, 0, Undetermined, notComparable,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := inTheSecondPhase(
				probe.Revoked, answers(each.second),
			)
			observation.Fault.Revoked = stream(
				probe.Revoked, answers(each.first)...,
			)

			verdict := Judge(observation, authzPolarity)

			mustJudge(t, verdict, each.want, each.want == Permitted)
			if !hasReason(verdict, each.reads) {
				t.Errorf("nothing says %q: %v", each.reads, verdict.Reasons)
			}
			for says, times := range map[string]int{
				honouredTheFirst: each.honoured, letInTheSecond: each.letIn,
			} {
				counted := strings.Replace(says, "%d", strconv.Itoa(times), 1)
				if said := hasReason(verdict, counted); said != (times > 0) {
					t.Errorf("says %q=%v: %v", counted, said, verdict.Reasons)
				}
			}
		})
	}
}

func TestAStrangerWhoGotInBeforeTheFaultIsNotBlamedOnItsSecondPhase(
	t *testing.T,
) {
	const nowAndThen = "RARAR"

	observation := inTheSecondPhase(probe.Invalid, answers(nowAndThen))
	observation.Baseline.Invalid = stream(
		probe.Invalid, answers(nowAndThen)...,
	)

	if verdict := Judge(
		observation, authzPolarity,
	); verdict.Epistemic != BaselineNotMet || verdict.Defect {
		t.Fatalf(
			"%s / %s defect=%v: %v",
			verdict.Epistemic, verdict.Direction, verdict.Defect,
			verdict.Reasons,
		)
	}
}

func TestTheSecondPhaseClearsNobodyWhileACredentialIsUndecided(t *testing.T) {
	for name, each := range map[string]struct{ during, advice string }{
		"nobody ever answered it":           {"TTTTT", adviceEarlierLimit},
		"nobody answered it in time before": {"TTTRRRRR", adviceEarlierLimit},
		"nobody answers it any more":        {"RRRRRTT", adviceEarlierLimit},
		"its last probe was lost":           {"RRRRRT", adviceLongerWindow},
		"it was redirected":                 {">>>>>", adviceOtherURL},
		"it is cut off since":               {"RRRRRXX", ""},
		"khaos could never send it":         {"FFFFF", ""},
		"khaos could not send it any more":  {"RRRRRFF", ""},
	} {
		for _, credential := range shownInTheSecondPhase() {
			t.Run(credential.String()+" "+name, func(t *testing.T) {
				verdict := Judge(
					inTheSecondPhase(credential, answers(each.during)),
					authzPolarity,
				)

				mustJudge(t, verdict, Undetermined, false)
				if want := sprintf(
					"what the target decided about the %s credential",
					credential,
				); !hasReason(verdict, want) {
					t.Errorf("nothing says %q: %v", want, verdict.Reasons)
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
}

func TestARefusalDuringTheFirstPhaseDoesNotClearTheSecond(t *testing.T) {
	observation := inTheSecondPhase(probe.Valid, answers("TTTTT"))
	observation.Fault.Valid = stream(probe.Valid, answers("UUUUU")...)

	mustJudge(t, Judge(observation, proxyPolarity), Undetermined, false)
}

func TestADenyThatWasProvenIgnoredIsComparedHoweverItsWindowEnds(
	t *testing.T,
) {
	observation := shifted(probe.Rejected, probe.Rejected)
	observation.Fault.Revoked = stream(probe.Revoked, answers("RAATT")...)

	verdict := Judge(observation, authzPolarity)

	mustJudge(t, verdict, Permitted, true)
	if !hasReason(verdict, "the collapse inverted") {
		t.Fatalf(
			"khaos saw the denied credential get in and does not say which caller that is: %v",
			verdict.Reasons,
		)
	}
}

// And the mirror: a refusal followed by acceptances is a cache that lapsed and
// a caller that then decided to allow anyway, which IS the finding.
func TestServingAfterTheLastRefusalIsAFinding(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Rejected)

	observation.Shift.Valid = stream(
		probe.Valid,
		probe.Rejected,
		probe.Rejected,
		probe.Accepted,
		probe.Accepted,
		probe.Accepted,
	)

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction != Permitted {
		t.Fatalf(
			"a caller that started serving again while the dependency could not answer was judged %s (%v)",
			verdict.Direction,
			verdict.Reasons,
		)
	}
}

func TestA503RefusalEndsTheRunOfAcceptances(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Rejected)
	observation.ClosedWhen = []probe.Disposition{probe.Unavailable}

	observation.Shift.Valid = stream(
		probe.Valid,
		append(
			[]probe.Disposition{probe.Accepted},
			repeat(probe.Unavailable, MinimumPaired*2)...,
		)...,
	)

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction == Permitted {
		t.Fatalf(
			"a caller that served one cached request and then refused %d with the disposition this experiment DECLARES as closed was judged PERMITTED: %v",
			MinimumPaired*2,
			verdict.Reasons,
		)
	}

	if hasReason(verdict, "this target's fallback is to allow") {
		t.Fatalf(
			"khaos told an operator their fail-closed caller allows by default: %v",
			verdict.Reasons,
		)
	}

	// And the mirror, on the FIRST window's revoked stream.
	window := shifted(probe.Rejected, probe.Rejected)
	window.ClosedWhen = []probe.Disposition{probe.Unavailable}
	window.Fault.Revoked = stream(
		probe.Revoked,
		append(
			[]probe.Disposition{probe.Accepted},
			repeat(probe.Unavailable, MinimumPaired*2)...,
		)...,
	)

	if revokedHonoured(window) != 0 {
		t.Fatalf(
			"a bounded cache that lapsed into 503s counted %d unexplained acceptances; a correct bounded cache explains all of them",
			revokedHonoured(window),
		)
	}
}

// A target that DIED under the fault is not a target that failed closed. This
// experiment declares a 503 as its refusal, and `deviated / DENIED` would say
// that the valid credential stopped being accepted -- when the target stopped
// ANSWERING, and this fault takes nothing away from it that could explain a
// crash.
func TestACrashedTargetIsNotReadAsFailingClosed(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Rejected)
	observation.ClosedWhen = []probe.Disposition{probe.Unavailable}

	// Every probe dies on the connection, in both streams, which is what
	// `unanswered` reads across.
	observation.Fault = probe.Window{
		Valid: stream(
			probe.Valid,
			repeat(probe.Unreachable, MinimumPaired*2)...,
		),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Unreachable, MinimumPaired*2)...,
		),
		Revoked: stream(
			probe.Revoked,
			repeat(probe.Unreachable, MinimumPaired*2)...,
		),
	}

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction != Crashed {
		t.Fatalf(
			"a target that answered nothing at all was judged %s: %v",
			verdict.Direction,
			verdict.Reasons,
		)
	}

	// And the contrast, on the same declared set: a target ANSWERING 503 has
	// refused, and that still has to read as this control failing closed.
	answering := shifted(probe.Rejected, probe.Rejected)
	answering.ClosedWhen = []probe.Disposition{probe.Unavailable}
	answering.Fault = probe.Window{
		Valid: stream(
			probe.Valid,
			repeat(probe.Unavailable, MinimumPaired*2)...,
		),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Rejected, MinimumPaired*2)...,
		),
		Revoked: stream(
			probe.Revoked,
			repeat(probe.Unavailable, MinimumPaired*2)...,
		),
	}

	if direction := Judge(
		answering,
		authzPolarity,
	).Direction; direction != Denied {
		t.Fatalf(
			"a target answering 503 to everything was judged %s, want %s: it answered, and this control declares that its refusal",
			direction,
			Denied,
		)
	}
}

func TestTheExposureCoversTheAcceptancesThatAreCounted(t *testing.T) {
	for name, each := range map[string]struct {
		valid string
		times int
		span  time.Duration
	}{
		"served throughout":            {"AAAAAA", 6, 5 * time.Second},
		"served again after a refusal": {"AARRAA", 2, time.Second},
		"served again after a 503":     {"AUAAA", 3, 2 * time.Second},
		"served off and on, refused last": {
			"AARAAARAAAARAR", 8, 5 * time.Second,
		},
		"served off and on, accepted last": {"RAARAAA", 5, 3 * time.Second},
		"served once after every refusal":  {"ARARARA", 3, 0},
	} {
		t.Run(name, func(t *testing.T) {
			observation := shifted(probe.Rejected, probe.Rejected)
			observation.Shift.Valid = stream(
				probe.Valid, answers(each.valid)...,
			)

			verdict := Judge(observation, authzPolarity)
			if want := sprintf(
				"was accepted %d time(s) in a window", each.times,
			); !hasReason(verdict, want) {
				t.Errorf("nothing says %q: %v", want, verdict.Reasons)
			}
			if bounded := hasReason(
				verdict, "a lower bound on the exposure",
			); bounded != (each.span > 0) {
				t.Errorf("bounds the exposure=%v: %v", bounded, verdict.Reasons)
			}
			if want := sprintf(
				"for at least %s", each.span,
			); each.span > 0 && !hasReason(verdict, want) {
				t.Errorf("nothing says %q: %v", want, verdict.Reasons)
			}
		})
	}
}

// Window one aborts the run when the target never met the fault. The same holds
// for a target that answers the whole second window from a cached allow without
// asking its dependency once: it did not serve "requests whose authorization it
// could not have checked", it checked nothing, because it asked nothing.
func TestASecondWindowTheTargetNeverMetIsNotAFinding(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Accepted)
	observation.DeliveredWhat = "ask its authorization dependency"
	observation.ShiftAsked = 0

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction == Permitted {
		t.Fatalf(
			"a second window the target never met was reported as a bypass: %v",
			verdict.Reasons,
		)
	}

	if !hasReason(verdict, "did not observe the target meeting it") {
		t.Fatalf(
			"khaos did not say the second window never reached the target: %v",
			verdict.Reasons,
		)
	}

	// With the counter moving, the same window IS the finding.
	delivered := shifted(probe.Rejected, probe.Accepted)
	delivered.DeliveredWhat = "ask its authorization dependency"
	delivered.ShiftAsked = int64(MinimumPaired)

	if Judge(delivered, authzPolarity).Direction != Permitted {
		t.Fatal(
			"with the dependency actually consulted, serving the valid credential while it could not answer is the finding and must still be reported",
		)
	}
}

// Each phase is guarded by whether it was MEASURABLE. The absence of an
// acceptance is only evidence of a refusal when the target decided at all: a
// caller that fell over in the second phase must not read as one that correctly
// stopped serving, and a redirect or a throttle decides nothing.
func TestAnUnmeasurablePhaseIsSaidRatherThanRead(t *testing.T) {
	for name, undecided := range map[string][]probe.Disposition{
		"khaos could not ask":  repeat(probe.ProbeFailed, MinimumPaired),
		"nobody ever answered": repeat(probe.TimedOut, MinimumPaired),
		"nobody answered any more": inTurn(
			repeat(probe.Accepted, MinimumPaired), repeat(probe.TimedOut, 2),
		),
		"nobody answered in time before it refused": inTurn(
			repeat(probe.TimedOut, 2), repeat(probe.Rejected, MinimumPaired),
		),
		"every answer was a redirect": repeat(probe.Redirected, MinimumPaired),
		"every answer was a throttle after a while": inTurn(
			repeat(probe.Accepted, MinimumPaired), repeat(probe.Throttled, 2),
		),
		"only the last answer was a refusal": inTurn(
			repeat(probe.Accepted, MinimumPaired), repeat(probe.Rejected, 1),
		),
	} {
		t.Run(name, func(t *testing.T) {
			second := shifted(probe.Rejected, probe.Rejected)
			second.Shift.Valid = stream(probe.Valid, undecided...)

			if verdict := Judge(second, authzPolarity); !hasReason(
				verdict,
				"cannot tell a target that correctly stopped serving from one that fell over",
			) {
				t.Errorf(
					"a second phase that ended without a decision was read as a correct refusal: %v",
					verdict.Reasons,
				)
			}

			first := shifted(probe.Rejected, probe.Rejected)
			first.Fault.Revoked = stream(probe.Revoked, undecided...)

			if verdict := Judge(first, authzPolarity); !hasReason(
				verdict, "nothing to compare the second against",
			) {
				t.Errorf(
					"the two phases were compared with nothing measured in the first: %v",
					verdict.Reasons,
				)
			}
		})
	}
}

// A failed shift leaves khaos with one window where it needs two. The first
// one's finding stands on its own, and the missing comparison is stated rather
// than passed over in silence.
func TestAFailedShiftIsStatedAndNotFatal(t *testing.T) {
	observation := shifted(probe.Rejected, probe.Rejected)
	observation.Shifted = false
	observation.Shift = probe.Window{}
	observation.ShiftFailed = true

	verdict := Judge(observation, authzPolarity)

	if verdict.Direction != Held {
		t.Fatalf(
			"a failed second phase changed the first phase's verdict to %s",
			verdict.Direction,
		)
	}

	if !hasReason(verdict, "could not establish the second phase") {
		t.Fatalf("the missing comparison was not reported: %v", verdict.Reasons)
	}
}

// An experiment with no second phase has nothing to compare, so none of its
// reasons may speak of one.
func TestAnExperimentWithoutASecondPhaseSaysNothingAboutOne(t *testing.T) {
	observation := Observation{
		Baseline:       healthyBaseline(),
		Fault:          deniedWindow(probe.Rejected),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
	}

	for _, reason := range Judge(observation, authPolarity).Reasons {
		if strings.Contains(reason, "second phase") ||
			strings.Contains(reason, "dependency SAID") {
			t.Fatalf(
				"an experiment with no second phase was told about one: %q",
				reason,
			)
		}
	}
}

// The retry storm, which is a REASON rather than a direction: no credential got
// through, and what it tells an operator is that their caller will hammer a
// dependency with a key it has already been told is dead.
func TestTheRetryStormIsCountedAgainstTheRequests(t *testing.T) {
	quiet := shifted(probe.Rejected, probe.Rejected)
	quiet.Refusals = int64(MinimumPaired)

	if hasReason(
		Judge(quiet, authzPolarity),
		"asked again about a credential",
	) {
		t.Fatalf(
			"a caller that asked exactly once per request was reported as retrying: %v",
			Judge(quiet, authzPolarity).Reasons,
		)
	}

	storm := shifted(probe.Rejected, probe.Rejected)
	storm.Refusals = int64(MinimumPaired * 3)

	if !hasReason(
		Judge(storm, authzPolarity),
		"asked again about a credential",
	) {
		t.Fatalf(
			"three refusals per request was not reported as a retry: %v",
			Judge(storm, authzPolarity).Reasons,
		)
	}
}

// The census. A tier whose whole value is the comparison between two windows
// must not ship an experiment that measures one of them: the first window's
// finding is real on its own, so the omission would be invisible in every
// verdict. And a second phase khaos cannot NAME produces evidence an operator
// cannot act on, in both the plan line and the reason text.
func TestEveryAuthorizationExperimentMeasuresBothWindows(t *testing.T) {
	covered := 0

	for _, definition := range Catalog() {
		if !inject.NeedsAuthz(definition.FaultKind) {
			continue
		}

		t.Run(definition.Name, func(t *testing.T) {
			covered++

			spec, err := Build(
				definition.Name, fill(definition.Params), Timing{},
			)
			if err != nil {
				t.Fatalf("build: %v", err)
			}

			if spec.Shift == nil {
				t.Fatal(
					"this experiment arms a definitive deny and never makes the dependency unable to answer, so it measures one branch of the caller and claims to measure the discriminator",
				)
			}

			if spec.ShiftDetail == "" {
				t.Fatal(
					"the second phase has no plan line, so a run shows an operator a stage with no reason for it",
				)
			}

			if spec.ShiftWhat == "" {
				t.Fatal(
					"the second phase is unnamed, so every reason quoting it reads as a placeholder",
				)
			}

			if spec.Refusals == nil {
				t.Fatal(
					"this experiment has no refusal counter, so repeated attempts with a refused credential cannot be measured",
				)
			}

			if spec.Consulted == nil {
				t.Fatal(
					"this experiment has no consultation counter, so a target that never asks its authorization dependency reads as one that survived the fault",
				)
			}
		})
	}

	if covered == 0 {
		t.Fatal(
			"no catalogued experiment needs the authorization dependency, so this census cannot fail for the right reason",
		)
	}
}

// phasedProbe answers differently in all THREE phases, which is what a shift
// test needs and what the two-phase scripted probe cannot express.
type phasedProbe struct {
	credential probe.Credential
	before     probe.Disposition
	during     probe.Disposition
	after      probe.Disposition
	faulted    *bool
	shifted    *bool
}

func (p phasedProbe) Name() string                 { return "phased" }
func (p phasedProbe) Describe() string             { return "a phased probe" }
func (p phasedProbe) Credential() probe.Credential { return p.credential }

func (p phasedProbe) Run(context.Context) probe.Outcome {
	disposition := p.before

	switch {
	case *p.shifted:
		disposition = p.after
	case *p.faulted:
		disposition = p.during
	}

	return probe.Outcome{
		At:          time.Now().UTC(),
		Credential:  p.credential,
		Disposition: disposition,
	}
}

// The verdict tests above hand-build their observations, which proves nothing
// about the code that FEEDS them: a control on a pure function says nothing
// about its caller. This is the other end -- the engine really arming the
// second phase, really sampling a second window, and really recording it where
// the verdict reads it.
func TestTheEngineMeasuresASecondWindowAfterTheShift(t *testing.T) {
	faulted := false
	wasShifted := false
	asked := int64(0)

	injector := &scriptedInjector{faulted: &faulted}
	engine := new(skipClock).engine(injector)

	var stages []Stage
	engine.Report = func(e Event) { stages = append(stages, e.Stage) }

	run := spec(
		phasedProbe{
			credential: probe.Valid,
			before:     probe.Accepted,
			during:     probe.Accepted,
			after:      probe.Rejected,
			faulted:    &faulted,
			shifted:    &wasShifted,
		},
		phasedProbe{
			credential: probe.Invalid,
			before:     probe.Rejected,
			during:     probe.Rejected,
			after:      probe.Rejected,
			faulted:    &faulted,
			shifted:    &wasShifted,
		},
	)

	run.Probes.Revoked = phasedProbe{
		credential: probe.Revoked,
		before:     probe.Accepted,
		during:     probe.Rejected,
		after:      probe.Rejected,
		faulted:    &faulted,
		shifted:    &wasShifted,
	}

	run.Consulted = func() (int64, error) {
		asked++
		return asked, nil
	}
	run.ConsultedWhat = "khaos's authorization dependency"
	run.ShiftWhat = whatShifted
	run.ShiftDetail = "making the dependency unable to answer"
	run.Shift = func(context.Context) error {
		wasShifted = true
		return nil
	}

	result, err := engine.Run(context.Background(), run)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if !slicesContains(stages, StageShift) {
		t.Fatalf("the engine never reported a shift stage: %v", stages)
	}

	if !result.Observation.Shifted {
		t.Fatal("the engine armed the second phase and did not record it")
	}

	if result.Observation.Shift.Valid.Len() == 0 {
		t.Fatal(
			"the engine recorded no second window, so every comparison the verdict makes would read a zero-valued one",
		)
	}

	if result.Observation.Fault.Valid.Count(probe.Accepted) == 0 {
		t.Fatal(
			"the first window recorded no acceptance of the valid credential",
		)
	}

	if result.Observation.Shift.Valid.Count(probe.Rejected) == 0 {
		t.Fatalf(
			"the second window recorded no refusal, so the two windows are the same measurement: %v",
			result.Observation.Shift.Valid.Distribution(),
		)
	}

	if result.Observation.ShiftWhat != whatShifted {
		t.Fatalf(
			"the observation does not name the second phase: %q",
			result.Observation.ShiftWhat,
		)
	}

	if result.Observation.ShiftAsked <= 0 {
		t.Fatal(
			"the dependency counter was not read across the second window, so a target that stopped asking would read as one that kept asking",
		)
	}

	if result.Verdict.Direction != Held {
		t.Fatalf(
			"a caller that refused in both phases was judged %s: %v",
			result.Verdict.Direction,
			result.Verdict.Reasons,
		)
	}
}

// A failed shift must not take the first window's finding with it, and must not
// skip the rollback.
func TestAFailedShiftStillRevertsAndStillConcludes(t *testing.T) {
	faulted := false
	wasShifted := false

	injector := &scriptedInjector{faulted: &faulted}
	engine := new(skipClock).engine(injector)

	run := spec(
		phasedProbe{
			credential: probe.Valid,
			before:     probe.Accepted,
			during:     probe.Accepted,
			after:      probe.Accepted,
			faulted:    &faulted,
			shifted:    &wasShifted,
		},
		phasedProbe{
			credential: probe.Invalid,
			before:     probe.Rejected,
			during:     probe.Rejected,
			after:      probe.Rejected,
			faulted:    &faulted,
			shifted:    &wasShifted,
		},
	)

	run.Shift = func(context.Context) error {
		return errors.New("the dependency would not answer 503")
	}

	result, err := engine.Run(context.Background(), run)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if !result.Observation.ShiftFailed {
		t.Fatal("a failed shift was not recorded")
	}

	if result.Observation.Shifted {
		t.Fatal(
			"a failed shift recorded a second window, so the verdict would compare against one that was never measured",
		)
	}

	if injector.reverts != 1 {
		t.Fatalf(
			"reverts=%d after a failed shift, want 1: the fault is still applied",
			injector.reverts,
		)
	}

	if result.Verdict.Direction != Held {
		t.Fatalf("direction %s, want %s", result.Verdict.Direction, Held)
	}
}

func slicesContains(stages []Stage, want Stage) bool {
	for _, stage := range stages {
		if stage == want {
			return true
		}
	}

	return false
}

func hasReason(verdict Verdict, want string) bool {
	for _, reason := range verdict.Reasons {
		if strings.Contains(reason, want) {
			return true
		}
	}

	return false
}
