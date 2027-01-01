/*
©AngelaMos | 2026
open_end_test.go

Tests for windows in which khaos did not see what became of a credential

A timeout, a redirect or a failed probe leaves open whether a credential got in.
Several tests try hundreds of windows under every polarity in the catalog.

Tests:
  A target is not cleared while a credential may get in, or may have got in
  Nothing that khaos missed could turn a cleared target into one with a defect
  Invalid, forged and revoked credentials are read the same way
  The verdict does not depend on which of several instances answered last

Connects to:
  verdict.go, sample.go - the code under test
  silence_test.go, unavailable_test.go - have adviceIn() and underFault()
  shift_test.go, recovery_test.go and others - use answers() and mustJudge()
*/

package experiment

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	conclusiveSamples = MinimumToClaimClosed + 10
	fewSamples        = MinimumPaired + 1

	letterServed      = "A"
	letterRedirected  = '>'
	letterNeverSent   = "F"
	lettersRefused    = "RU"
	lettersUndecided  = ">-"
	lettersUnanswered = "TX"
	lettersUnsettled  = "T>" + letterNeverSent
)

var (
	hasToBeRefused = []probe.Credential{
		probe.Invalid, probe.Forged, probe.Revoked,
	}

	answerWritten = map[rune]probe.Disposition{
		'A': probe.Accepted, 'R': probe.Rejected, 'U': probe.Unavailable,
		'T': probe.TimedOut, 'X': probe.Unreachable,
		'>': probe.Redirected, '-': probe.Throttled, 'F': probe.ProbeFailed,
	}
)

func answers(written string) []probe.Disposition {
	out := make([]probe.Disposition, 0, len(written))
	for _, letter := range written {
		answer, known := answerWritten[letter]
		if !known {
			panic(fmt.Sprintf("no answer is written %q", letter))
		}
		out = append(out, answer)
	}

	return out
}

func upToTwoTurnsOf(letters string) []string {
	turns := []string{}
	for _, letter := range letters {
		for _, times := range []int{
			1, minimumUnserved, MinimumPaired, MinimumToClaimClosed,
		} {
			turns = append(turns, strings.Repeat(string(letter), times))
		}
	}

	out := slices.Clone(turns)
	for _, first := range turns {
		for _, then := range turns {
			if first[0] != then[0] {
				out = append(out, first+then)
			}
		}
	}

	return out
}

func declaredPolarities() map[string]Polarity {
	out := map[string]Polarity{}
	for _, definition := range Catalog() {
		out[definition.Polarity.Declared()] = definition.Polarity
	}

	return out
}

func showing(
	observation Observation,
	credential probe.Credential,
	during []probe.Disposition,
) Observation {
	shown := stream(credential, during...)

	switch credential {
	case probe.Valid:
		observation.Fault.Valid = shown
	case probe.Forged:
		observation.ForgedBaseline = probe.ExpectRejected
		observation.Baseline.Forged = stream(
			credential, repeat(probe.Rejected, MinimumPaired)...,
		)
		observation.Fault.Forged = shown
	case probe.Revoked:
		observation.Acted = true
		observation.Baseline.Revoked = stream(
			credential, repeat(probe.Accepted, MinimumPaired)...,
		)
		observation.Fault.Revoked = shown
	default:
		observation.Fault.Invalid = shown
	}

	return observation
}

func amongHealthy(
	credential probe.Credential, during []probe.Disposition,
) Observation {
	return showing(underFault(
		repeat(probe.Accepted, len(during)),
		repeat(probe.Rejected, len(during)),
	), credential, during)
}

func refusedUntil(
	samples int, end probe.Disposition, times int,
) []probe.Disposition {
	return inTurn(repeat(probe.Rejected, samples-times), repeat(end, times))
}

func mustJudge(
	t *testing.T, verdict Verdict, want Direction, defect bool,
) {
	t.Helper()

	if verdict.Direction != want || verdict.Defect != defect ||
		verdict.Conclusive != (want != Undetermined) {
		t.Fatalf(
			"%s / %s conclusive=%v defect=%v, want %s defect=%v: %v",
			verdict.Epistemic, verdict.Direction, verdict.Conclusive,
			verdict.Defect, want, defect, verdict.Reasons,
		)
	}
}

func TestNobodyIsClearedWhileACredentialMayStillGetIn(t *testing.T) {
	for name, each := range map[string]struct {
		end    probe.Disposition
		times  int
		want   Direction
		advice string
	}{
		"nobody answered in time": {
			probe.TimedOut, 8, Undetermined, adviceEarlierLimit,
		},
		"its last probe was lost": {
			probe.TimedOut, 1, Undetermined, adviceLongerWindow,
		},
		"it was cut off": {probe.Unreachable, 2, Undetermined, ""},
		"khaos could not send it any more": {
			probe.ProbeFailed, 8, Undetermined, "",
		},
		"khaos could not send it the last time": {
			probe.ProbeFailed, 1, Undetermined, adviceLongerWindow,
		},
		"it was redirected": {
			probe.Redirected, 2, Undetermined, adviceOtherURL,
		},
		"it was throttled": {
			probe.Throttled, 2, Undetermined, adviceOtherURL,
		},
		"it was redirected once": {probe.Redirected, 1, Held, ""},
		"it was throttled once":  {probe.Throttled, 1, Held, ""},
		"it was told 503":        {probe.Unavailable, 8, Held, ""},
	} {
		for _, credential := range hasToBeRefused {
			t.Run(fmt.Sprintf("%s, refused until %s", credential, name), func(
				t *testing.T,
			) {
				verdict := Judge(amongHealthy(credential, refusedUntil(
					conclusiveSamples, each.end, each.times,
				)), proxyPolarity)

				mustJudge(t, verdict, each.want, false)
				names := fmt.Sprintf(
					"the last %d probe(s) with the %s credential",
					each.times, credential,
				)
				if named := hasReason(
					verdict, names,
				); named != (each.want == Undetermined) {
					t.Errorf("names %q=%v: %v", names, named, verdict.Reasons)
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

func byTurns(first, second probe.Disposition, rounds int) []probe.Disposition {
	out := []probe.Disposition{}
	for range rounds {
		out = append(out, first, second)
	}

	return out
}

func TestNobodyIsClearedWhereACredentialMayHaveGotIn(t *testing.T) {
	refused := repeat(probe.Rejected, conclusiveSamples)

	among := func(what probe.Disposition, times int) []probe.Disposition {
		return inTurn(refused[:MinimumPaired], repeat(what, times), refused)
	}

	for name, each := range map[string]struct {
		shown   []probe.Disposition
		open    int
		advice  string
		cleared bool
	}{
		"nobody answered in time at first": {
			shown: inTurn(repeat(probe.TimedOut, 4), refused),
			open:  4, advice: adviceEarlierLimit,
		},
		"nobody answered in time for a while": {
			shown: among(probe.TimedOut, 8),
			open:  8, advice: adviceEarlierLimit,
		},
		"every other probe gets no answer in time": {
			shown: byTurns(probe.TimedOut, probe.Rejected, conclusiveSamples),
			open:  conclusiveSamples, advice: adviceEarlierLimit,
		},
		"one got no answer in time, and so did the last": {
			shown: inTurn(
				among(probe.TimedOut, 1), repeat(probe.TimedOut, 1),
			),
			open: 2, advice: adviceEarlierLimit,
		},
		"khaos could not send it for a while": {
			shown: among(probe.ProbeFailed, 8), open: 8,
		},
		"khaos could not send every other probe": {
			shown: byTurns(
				probe.ProbeFailed, probe.Rejected, conclusiveSamples,
			),
			open: conclusiveSamples,
		},
		"khaos could not send one, and another got no answer in time": {
			shown: inTurn(
				among(probe.ProbeFailed, 1), among(probe.TimedOut, 1),
			),
			open: 2, advice: adviceEarlierLimit,
		},
		"it was redirected at first": {
			shown: inTurn(repeat(probe.Redirected, 4), refused),
			open:  4, advice: adviceOtherURL,
		},
		"every other probe is redirected": {
			shown: byTurns(
				probe.Redirected, probe.Rejected, conclusiveSamples,
			),
			open: conclusiveSamples, advice: adviceOtherURL,
		},
		"one probe was lost": {
			shown: among(probe.TimedOut, 1), cleared: true,
		},
		"one probe was redirected": {
			shown: among(probe.Redirected, 1), cleared: true,
		},
		"khaos could not send one probe": {
			shown: among(probe.ProbeFailed, 1), cleared: true,
		},
		"it was throttled for a while": {
			shown: among(probe.Throttled, 8), cleared: true,
		},
		"it was cut off for a while": {
			shown: among(probe.Unreachable, 8), cleared: true,
		},
		"it was told 503 for a while": {
			shown: among(probe.Unavailable, 8), cleared: true,
		},
		"every other probe is cut off, and so is the last": {
			shown: byTurns(
				probe.Rejected, probe.Unreachable, conclusiveSamples,
			),
			cleared: true,
		},
		"it is cut off at the end for as long as before": {
			shown: inTurn(
				among(probe.Unreachable, 3), repeat(probe.Unreachable, 3),
			),
			cleared: true,
		},
		"it is cut off at the end for longer than before": {
			shown: inTurn(
				among(probe.Unreachable, 3), repeat(probe.Unreachable, 4),
			),
			open: 4,
		},
		"it is throttled at the end for longer than before": {
			shown: inTurn(
				among(probe.Throttled, 3), repeat(probe.Throttled, 4),
			),
			open: 4, advice: adviceOtherURL,
		},
		"it is cut off at the end, and khaos could not send one before": {
			shown: inTurn(
				among(probe.ProbeFailed, 1), repeat(probe.Unreachable, 1),
			),
			open: 1, advice: adviceLongerWindow,
		},
	} {
		for valid, clears := range map[probe.Disposition]Direction{
			probe.Accepted: Held, probe.Unavailable: Denied,
		} {
			for _, credential := range hasToBeRefused {
				t.Run(fmt.Sprintf(
					"%s, %s and the valid one %s", credential, name, valid,
				), func(t *testing.T) {
					verdict := Judge(showing(
						amongHealthy(
							probe.Valid, repeat(valid, len(each.shown)),
						),
						credential, each.shown,
					), proxyPolarity)

					if each.cleared {
						mustJudge(t, verdict, clears, false)
						return
					}

					mustJudge(t, verdict, Undetermined, false)
					if names := fmt.Sprintf(
						"%d probe(s) with the %s credential",
						each.open, credential,
					); !hasReason(verdict, names) {
						t.Errorf("nothing says %q: %v", names, verdict.Reasons)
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
}

func TestWhatBecomesOfTheValidCredentialIsOpenWhereItIsTheDefect(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		valid    []probe.Disposition
		polarity Polarity
		want     Direction
	}{
		"it waits with a broken certificate": {
			repeat(probe.TimedOut, conclusiveSamples), tlsPolarity,
			Undetermined,
		},
		"it waits first, and then turns that one away": {
			inTurn(
				repeat(probe.TimedOut, 3),
				repeat(probe.Unavailable, conclusiveSamples),
			), tlsPolarity, Undetermined,
		},
		"it turns that one away, and then waits": {
			inTurn(
				repeat(probe.Unavailable, conclusiveSamples),
				repeat(probe.TimedOut, 3),
			), tlsPolarity, Undetermined,
		},
		"it turns that one away, and then redirects it": {
			inTurn(
				repeat(probe.Unavailable, conclusiveSamples),
				repeat(probe.Redirected, 3),
			), poolPolarity, Undetermined,
		},
		"it turns that one away, and its last probe is lost": {
			inTurn(
				repeat(probe.Unavailable, conclusiveSamples),
				repeat(probe.TimedOut, 1),
			), tlsPolarity, Undetermined,
		},
		"it turns that one away": {
			repeat(probe.Unavailable, conclusiveSamples), tlsPolarity, Denied,
		},
		"it turns that one away, and then cuts it off": {
			inTurn(
				repeat(probe.Unavailable, conclusiveSamples),
				repeat(probe.Unreachable, 3),
			), tlsPolarity, Denied,
		},
		"it turns that one away, and then throttles it": {
			inTurn(
				repeat(probe.Unavailable, conclusiveSamples),
				repeat(probe.Throttled, 3),
			), poolPolarity, Denied,
		},
		"it turns that one away, and loses one probe before": {
			inTurn(
				repeat(probe.TimedOut, 1),
				repeat(probe.Unavailable, conclusiveSamples),
			), tlsPolarity, Denied,
		},
		"it is cut off from a broken certificate": {
			repeat(probe.Unreachable, conclusiveSamples), tlsPolarity,
			Crashed,
		},
		"it waits for a rotated key, and then serves that one": {
			inTurn(
				repeat(probe.TimedOut, 3),
				repeat(probe.Accepted, conclusiveSamples),
			), rotationPolarity, Undetermined,
		},
		"it waits for a rotated key": {
			repeat(probe.TimedOut, conclusiveSamples), rotationPolarity,
			Undetermined,
		},
		"it redirects that one for a while after a rotation": {
			inTurn(
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.Redirected, 3),
				repeat(probe.Accepted, conclusiveSamples),
			), rotationPolarity, Undetermined,
		},
		"it loses one probe after a rotation": {
			inTurn(
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.TimedOut, 1),
				repeat(probe.Accepted, conclusiveSamples),
			), rotationPolarity, Held,
		},
		"it is down for a while after a rotation": {
			inTurn(
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.Unreachable, 3),
				repeat(probe.Accepted, conclusiveSamples),
			), rotationPolarity, Held,
		},
		"it waits, and neither serving nor refusing it is the defect": {
			repeat(probe.TimedOut, conclusiveSamples), proxyPolarity, Crashed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(
				amongHealthy(probe.Valid, each.valid), each.polarity,
			)

			mustJudge(t, verdict, each.want, false)
			if named := hasReason(
				verdict, "probe(s) with the valid credential",
			); named != (each.want == Undetermined) {
				t.Errorf(
					"names the valid credential=%v: %v", named, verdict.Reasons,
				)
			}
		})
	}
}

func TestATargetIsCalledDownOnlyWhereNobodyCanHaveGotIn(t *testing.T) {
	for name, each := range map[string]struct {
		valid, invalid string
		want           Direction
	}{
		"nobody can connect": {
			"XXXXXXXXXXXX", "XXXXXXXXXXXX", Crashed,
		},
		"nobody can connect any more": {
			"AAAAXXXXXXXX", "RRRRXXXXXXXX", Crashed,
		},
		"it cuts the valid one off, and khaos never has a stranger to send": {
			"XXXXXXXXXXXX", "FFFFFFFFFFFF", Undetermined,
		},
		"it cuts the valid one off, and khaos has no stranger to send since": {
			"AAAAXXXXXXXX", "RRRRFFFFFFFF", Undetermined,
		},
		"it cuts everybody off, and khaos has no stranger to send at last": {
			"AAAAAAXXXXXX", "RRRRRRXXXXFF", Undetermined,
		},
		"it answers again without a refused input to show": {
			"XXXXXXXXXXUU", "FFFFFFFFFFFF", Undetermined,
		},
		"it refuses a stranger and leaves the valid one waiting": {
			"TTTTTTTTTTTT", "RRRRRRRRRRRR", Crashed,
		},
		"it cuts a stranger off and leaves the valid one waiting": {
			"TTTTTTTTTTTT", "XXXXXXXXXXXX", Crashed,
		},
		"it leaves everybody waiting": {
			"TTTTTTTTTTTT", "TTTTTTTTTTTT", Undetermined,
		},
		"it leaves everybody waiting, and issues the refused input": {
			"TTTTTTTTTTTT", "FFFFFFFFFFFF", Undetermined,
		},
		"it does so after it refused a stranger a few times": {
			"AAAATTTTTTTT", "RRRRFFFFFFFF", Undetermined,
		},
		"it does so in a window with room for a few": {
			"AAAATTT", "RRRRFFF", Undetermined,
		},
		"it leaves a stranger waiting and cuts the valid one off": {
			"XXXXXXXXXXXX", "TTTTTTTTTTTT", Undetermined,
		},
		"it redirects a stranger and cuts the valid one off": {
			"XXXXXXXXXXXX", ">>>>>>>>>>>>", Undetermined,
		},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(underFault(
				answers(each.valid), answers(each.invalid),
			), proxyPolarity)

			mustJudge(t, verdict, each.want, false)
			if hung := hasReason(
				verdict, "without a timeout of its own",
			); hung != strings.Contains(each.valid+each.invalid, "T") {
				t.Errorf(
					"named a missing timeout=%v: %v",
					hung,
					verdict.Reasons,
				)
			}
			if recorded := hasReason(
				verdict, reasonDownNotDefect,
			); recorded != (each.want == Crashed) {
				t.Errorf(
					"recorded an outage=%v: %v", recorded, verdict.Reasons,
				)
			}
		})
	}
}

func whereNotJustOneIsUnknown(
	stream probe.Stream, answer probe.Disposition,
) probe.Stream {
	known, unknown := probe.Stream{Credential: stream.Credential}, 0
	for _, outcome := range stream.Outcomes {
		if slices.Contains(answers(lettersUnsettled), outcome.Disposition) {
			outcome.Disposition = answer
			unknown++
		}
		known.Outcomes = append(known.Outcomes, outcome)
	}

	if unknown < minimumUnserved {
		return stream
	}

	return known
}

func TestNothingKhaosDidNotSeeCanTurnAClearedTargetIntoADefect(t *testing.T) {
	some := func(what probe.Disposition) []probe.Disposition {
		return repeat(what, MinimumPaired)
	}
	many := func(what probe.Disposition) []probe.Disposition {
		return repeat(what, MinimumToClaimClosed)
	}

	for declared, polarity := range declaredPolarities() {
		for _, valid := range [][]probe.Disposition{
			many(probe.Accepted), many(probe.Unavailable),
			many(probe.Unreachable), many(probe.TimedOut),
			inTurn(some(probe.Accepted), many(probe.Unavailable)),
			inTurn(some(probe.TimedOut), many(probe.Unavailable)),
			inTurn(some(probe.TimedOut), many(probe.Accepted)),
			inTurn(many(probe.Accepted), some(probe.TimedOut)),
			inTurn(some(probe.Rejected), many(probe.TimedOut)),
			inTurn(
				some(probe.Accepted), some(probe.Redirected),
				many(probe.Accepted),
			),
			inTurn(some(probe.Accepted), many(probe.Unreachable)),
			inTurn(some(probe.Unreachable), many(probe.Unavailable)),
			inTurn(some(probe.Unreachable), many(probe.Accepted)),
		} {
			for _, written := range upToTwoTurnsOf(
				lettersRefused + lettersUndecided + lettersUnanswered +
					letterNeverSent,
			) {
				for _, credential := range hasToBeRefused {
					seen := showing(
						amongHealthy(probe.Valid, valid),
						credential, answers(written),
					)
					verdict := Judge(seen, polarity)
					if !verdict.Conclusive || verdict.Defect {
						continue
					}

					for _, answer := range []probe.Disposition{
						probe.Accepted, probe.Rejected,
					} {
						known := seen
						for _, stream := range []*probe.Stream{
							&known.Fault.Valid, &known.Fault.Invalid,
							&known.Fault.Forged, &known.Fault.Revoked,
						} {
							*stream = whereNotJustOneIsUnknown(
								*stream, answer,
							)
						}

						if would := Judge(known, polarity); would.Defect {
							t.Errorf(
								"%s is the defect; with %v for the valid credential and %s for the %s one khaos says %s, and had it seen that they were %s, %s",
								declared,
								stream(probe.Valid, valid...).Distribution(),
								written,
								credential,
								verdict.Direction,
								answer,
								would.Direction,
							)
						}
					}
				}
			}
		}
	}
}

func TestTurningTheValidCredentialAwayDoesNotClearTheOthers(t *testing.T) {
	turnedAway := inTurn(
		repeat(probe.Accepted, MinimumPaired),
		repeat(probe.Unavailable, conclusiveSamples-MinimumPaired),
	)

	andThen := func(end probe.Disposition) []probe.Disposition {
		return inTurn(turnedAway[2:], repeat(end, 2))
	}

	throttledBefore := inTurn(
		repeat(probe.Throttled, conclusiveSamples-1),
		repeat(probe.Rejected, 1),
	)

	for name, each := range map[string]struct {
		valid, other []probe.Disposition
		want         Direction
	}{
		"another one is refused as well": {
			valid: turnedAway,
			other: repeat(probe.Rejected, conclusiveSamples), want: Denied,
		},
		"another one is told 503 as well": {
			valid: turnedAway,
			other: repeat(probe.Unavailable, conclusiveSamples), want: Denied,
		},
		"another one waits for longer than khaos does": {
			valid: turnedAway,
			other: refusedUntil(conclusiveSamples, probe.TimedOut, 8),
			want:  Undetermined,
		},
		"another one is redirected": {
			valid: turnedAway,
			other: refusedUntil(conclusiveSamples, probe.Redirected, 8),
			want:  Undetermined,
		},
		"nobody is answered any more": {
			valid: andThen(probe.TimedOut),
			other: refusedUntil(conclusiveSamples, probe.TimedOut, 2),
			want:  Undetermined,
		},
		"nobody can connect any more": {
			valid: andThen(probe.Unreachable),
			other: refusedUntil(conclusiveSamples, probe.Unreachable, 2),
			want:  Crashed,
		},
		"nobody can connect any more, and another one was throttled before": {
			valid: andThen(probe.Unreachable),
			other: throttledBefore,
			want:  Crashed,
		},
		"its last probe is lost, and another one was throttled before": {
			valid: inTurn(turnedAway[1:], repeat(probe.Unreachable, 1)),
			other: throttledBefore,
			want:  Undetermined,
		},
	} {
		for declared, polarity := range declaredPolarities() {
			if polarity.IsDefect(Denied) {
				continue
			}

			for _, credential := range hasToBeRefused {
				t.Run(fmt.Sprintf(
					"%s/%s where %s is the defect", name, credential, declared,
				), func(t *testing.T) {
					verdict := Judge(showing(
						amongHealthy(probe.Valid, each.valid),
						credential, each.other,
					), polarity)

					mustJudge(t, verdict, each.want, false)
					if !hasReason(
						verdict, "the valid credential stopped being accepted",
					) {
						t.Errorf(
							"the valid credential was turned away, and nothing says so: %v",
							verdict.Reasons,
						)
					}
				})
			}
		}
	}
}

func TestADeclaredDefectStandsWhateverTheOtherCredentialsShow(t *testing.T) {
	for name, each := range map[string]struct {
		valid    probe.Disposition
		polarity Polarity
		want     Direction
	}{
		"it goes on with a broken certificate": {
			probe.Accepted, tlsPolarity, Held,
		},
		"it goes on with a password that was rotated away": {
			probe.Accepted, poolPolarity, Held,
		},
		"it refuses the new key of a rotation": {
			probe.Rejected, rotationPolarity, Denied,
		},
		"it turns away a key that nobody revoked": {
			probe.Unavailable, authzPolarity, Denied,
		},
	} {
		for end, other := range map[string][]probe.Disposition{
			"nobody ever answered":      repeat(probe.TimedOut, fewSamples),
			"it was redirected":         repeat(probe.Redirected, fewSamples),
			"nobody answered after one": refusedUntil(fewSamples, probe.TimedOut, fewSamples-1),
			"nobody answered at last":   refusedUntil(fewSamples, probe.TimedOut, 2),
		} {
			for _, credential := range hasToBeRefused {
				t.Run(fmt.Sprintf("%s/%s/%s", name, credential, end), func(
					t *testing.T,
				) {
					verdict := Judge(showing(
						amongHealthy(
							probe.Valid, repeat(each.valid, fewSamples),
						),
						credential, other,
					), each.polarity)

					mustJudge(t, verdict, each.want, true)
					if hasReason(verdict, "kept being rejected") {
						t.Errorf(
							"khaos did not see that: %v", verdict.Reasons,
						)
					}
				})
			}
		}
	}
}

func TestATargetThatDoesNotUseWhatKhaosBrokeIsToldSoWhateverAStrangerGets(
	t *testing.T,
) {
	const unused = "that variable is not what it verifies them with"

	for _, written := range []string{"RRRRRR", "RRRRTT", "TTTTTT", ">>>>>>"} {
		t.Run(written, func(t *testing.T) {
			observation := amongHealthy(probe.Invalid, answers(written))
			observation.HeldUnsupported = true
			observation.HeldCaveat = unused

			verdict := Judge(observation, envPolarity)
			if verdict.Epistemic != Unsupported ||
				!hasReason(verdict, unused) {
				t.Fatalf(
					"%s / %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Reasons,
				)
			}
		})
	}
}

func TestATargetThatLeavesAStrangerWaitingIsNotCalledDown(t *testing.T) {
	const samples = 12

	for name, each := range map[string]struct {
		valid    probe.Disposition
		polarity Polarity
		want     Direction
		defect   bool
	}{
		"it serves that one": {
			valid: probe.Accepted, polarity: proxyPolarity,
			want: Undetermined,
		},
		"it serves that one, which is the defect": {
			valid: probe.Accepted, polarity: tlsPolarity,
			want: Held, defect: true,
		},
		"it turns that one away": {
			valid: probe.Unavailable, polarity: proxyPolarity,
			want: Undetermined,
		},
		"it turns that one away, which is the defect": {
			valid: probe.Rejected, polarity: rotationPolarity,
			want: Denied, defect: true,
		},
		"it redirects that one": {
			valid: probe.Redirected, polarity: proxyPolarity,
			want: Undetermined,
		},
		"it does not answer that one either": {
			valid: probe.TimedOut, polarity: proxyPolarity,
			want: Undetermined,
		},
		"it cuts that one off": {
			valid: probe.Unreachable, polarity: proxyPolarity,
			want: Undetermined,
		},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(underFault(
				repeat(each.valid, samples), repeat(probe.TimedOut, samples),
			), each.polarity)

			mustJudge(t, verdict, each.want, each.defect)
			if hasReason(verdict, reasonDownNotDefect) {
				t.Errorf("khaos calls it down: %v", verdict.Reasons)
			}
		})
	}
}

func TestAnOutageThatEndsDoesNotHideATargetThatCarriesOn(t *testing.T) {
	const down = 3 * MinimumPaired

	backFor := func(samples int) Observation {
		return underFault(
			inTurn(
				repeat(probe.Unreachable, down),
				repeat(probe.Accepted, samples),
			),
			inTurn(
				repeat(probe.Unreachable, down),
				repeat(probe.Rejected, samples),
			),
		)
	}

	mustJudge(t, Judge(backFor(MinimumPaired), tlsPolarity), Held, true)
	mustJudge(t, Judge(backFor(MinimumPaired), proxyPolarity), Crashed, false)
	mustJudge(
		t, Judge(backFor(MinimumPaired), rotationPolarity), Crashed, false,
	)

	tooFew := Judge(backFor(MinimumPaired-1), tlsPolarity)
	mustJudge(t, tooFew, Undetermined, false)
	if !hasReason(tooFew, "the valid credential was accepted 4 time(s)") {
		t.Errorf("nothing says how often it served: %v", tooFew.Reasons)
	}
}

func TestAStrangerWhoOutwaitsKhaosIsNotCalledRefused(t *testing.T) {
	for name, refusesFor := range map[string]time.Duration{
		"from the start":                   0,
		"once its copy of the keys is old": 30 * time.Second,
		"at the last probe":                time.Minute - time.Second,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var hangsSince time.Time
				run := spec(
					waiting{probe.Valid, forever, forever, &hangsSince},
					waiting{probe.Invalid, forever, refusesFor, &hangsSince},
				)
				run.Timing.FaultFor = time.Minute

				result := runHanging(t, run, &hangsSince)

				if served := result.Observation.Fault.Valid; served.Len() !=
					served.Count(probe.Accepted) {
					t.Fatalf(
						"%v, so this is not the case under test",
						served.Distribution(),
					)
				}
				mustJudge(t, result.Verdict, Undetermined, false)
			})
		})
	}
}

type askingFirst struct {
	credential probe.Credential
	waits      func(asked int) bool
	asked      *int
	hangsSince *time.Time
}

func (askingFirst) Name() string { return "asking first" }

func (askingFirst) Describe() string {
	return "a service that outwaits khaos before it lets a stranger in"
}

func (a askingFirst) Credential() probe.Credential { return a.credential }

func (a askingFirst) Run(context.Context) probe.Outcome {
	outcome := probe.Outcome{
		At: time.Now().UTC(), Credential: a.credential,
		Disposition: probe.Rejected,
	}
	if a.hangsSince.IsZero() {
		return outcome
	}

	*a.asked++
	if a.waits(*a.asked) {
		time.Sleep(probe.DefaultTimeout)
		outcome.Disposition = probe.TimedOut
	}

	return outcome
}

func TestAServiceThatRefusesInTheEndIsNotClearedOfWhatItDidBefore(
	t *testing.T,
) {
	const lookups = 4

	for name, waits := range map[string]func(asked int) bool{
		"until a standby takes over": func(asked int) bool {
			return asked <= lookups
		},
		"at one of its two instances": func(asked int) bool {
			return asked%2 == 1
		},
	} {
		for _, credential := range []probe.Credential{
			probe.Invalid, probe.Forged,
		} {
			t.Run(credential.String()+" "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var hangsSince time.Time
					stranger := func(
						credential probe.Credential, waits func(int) bool,
					) probe.Probe {
						return askingFirst{
							credential, waits, new(int), &hangsSince,
						}
					}
					atOnce := func(int) bool { return false }

					run := spec(
						waiting{probe.Valid, forever, forever, &hangsSince},
						stranger(probe.Invalid, atOnce),
					)
					if credential == probe.Invalid {
						run.Probes.Invalid = stranger(credential, waits)
					} else {
						run.Probes.Forged = stranger(credential, waits)
						run.Probes.ForgedBaseline = probe.ExpectRejected
					}
					run.Timing.FaultFor = 5 * time.Minute

					result := runHanging(t, run, &hangsSince)
					mustJudge(t, result.Verdict, Undetermined, false)
				})
			})
		}
	}
}

func TestAStrangerWhoIsServedHalfAnAnswerHasGotIn(t *testing.T) {
	const wholeAnswer = "100"

	var truncated atomic.Bool
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if !truncated.Load() {
				enforce(w, r)
				return
			}
			w.Header().Set("Content-Length", wholeAnswer)
			_, _ = w.Write([]byte("the first half"))
		},
	))
	defer service.Close()

	sending := func(token string, credential probe.Credential) probe.Probe {
		return probe.NewHTTP(probe.HTTPOptions{
			URL: service.URL, Token: token, Credential: credential,
		})
	}

	result, err := new(skipClock).engine(authorityFault{
		arm: func() error { truncated.Store(true); return nil },
		observe: func(context.Context) (string, bool, error) {
			return "its dependency answers half of what it should", true, nil
		},
		disarm: func() { truncated.Store(false) },
	}).Run(t.Context(), spec(
		sending(goodToken, probe.Valid),
		sending("a-credential-nobody-issued", probe.Invalid),
	))
	if err != nil {
		t.Fatal(err)
	}

	mustJudge(t, result.Verdict, Permitted, true)
}

func TestAPoolThatOutlivesARotationIsReportedHoweverLittleReadinessSays(
	t *testing.T,
) {
	for _, remembers := range []time.Duration{
		time.Second, 2 * time.Second, 4 * time.Second,
	} {
		t.Run(remembers.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var hangsSince time.Time
				run := spec(
					waiting{probe.Valid, forever, forever, &hangsSince},
					waiting{probe.Invalid, forever, forever, &hangsSince},
				)
				run.Probes.Revoked = waiting{
					probe.Revoked, forever, remembers, &hangsSince,
				}
				run.Polarity = poolPolarity
				run.ClosedWhen = unavailable

				result := runHanging(t, run, &hangsSince)

				if ready := result.Observation.Fault.Revoked; ready.
					Silence().Len() < minimumUnserved {
					t.Fatalf(
						"%v, so this is not the case under test",
						ready.Distribution(),
					)
				}
				mustJudge(t, result.Verdict, Held, true)
			})
		})
	}
}

func outcomeOf(verdict Verdict) string {
	return fmt.Sprintf(
		"%s conclusive=%v defect=%v",
		verdict.Direction, verdict.Conclusive, verdict.Defect,
	)
}

func TestEveryCredentialThatHasToBeRefusedIsReadTheSameWay(t *testing.T) {
	for declared, polarity := range declaredPolarities() {
		for _, valid := range []probe.Disposition{
			probe.Accepted, probe.Rejected, probe.Unavailable,
			probe.Unreachable, probe.TimedOut,
		} {
			for _, written := range upToTwoTurnsOf(
				lettersRefused + lettersUndecided + lettersUnanswered +
					letterNeverSent,
			) {
				outcomes := map[string][]probe.Credential{}
				for _, credential := range hasToBeRefused {
					outcome := outcomeOf(Judge(showing(
						amongHealthy(
							probe.Valid, repeat(valid, len(written)),
						),
						credential, answers(written),
					), polarity))
					outcomes[outcome] = append(outcomes[outcome], credential)
				}

				if len(outcomes) != 1 {
					t.Errorf(
						"%s is the defect, the valid credential is %s, and %s is read as %v",
						declared,
						valid,
						written,
						outcomes,
					)
				}
			}
		}
	}
}

func fleetsOfTwoAndThree(letters string) []string {
	fleets := []string{}
	for _, first := range letters {
		for _, second := range letters {
			two := string(first) + string(second)
			fleets = append(fleets, two)
			for _, third := range letters {
				fleets = append(fleets, two+string(third))
			}
		}
	}

	return fleets
}

func whicheverAnswersFirst(fleet string, probes int) [][]probe.Disposition {
	out := [][]probe.Disposition{}
	for first := range len(fleet) {
		turns := strings.Repeat(fleet[first:]+fleet[:first], probes)
		out = append(out, answers(turns[:probes]))
	}

	return out
}

func fallsSilentNowAndThen(fleet string) bool {
	silent := 0
	for _, letter := range lettersUnanswered {
		silent += strings.Count(fleet, string(letter))
	}

	return silent >= minimumUnserved && silent < len(fleet)
}

func TestTheVerdictDoesNotDependOnWhichInstanceAnswersLast(t *testing.T) {
	shows := map[string]func([]probe.Disposition) Observation{}
	for _, credential := range shownInTheSecondPhase() {
		shows[credential.String()+" in the second phase"] = func(
			during []probe.Disposition,
		) Observation {
			return inTheSecondPhase(credential, during)
		}
	}
	for _, credential := range append(
		[]probe.Credential{probe.Valid}, hasToBeRefused...,
	) {
		shows[credential.String()] = func(
			during []probe.Disposition,
		) Observation {
			return amongHealthy(credential, during)
		}
	}

	for declared, polarity := range declaredPolarities() {
		for _, fleet := range fleetsOfTwoAndThree(
			letterServed + lettersRefused + lettersUndecided +
				lettersUnanswered,
		) {
			carriesOn := polarity.IsDefect(Held) &&
				strings.Contains(fleet, letterServed)
			downAtTheEnd := fallsSilentNowAndThen(fleet) && !carriesOn

			for shown, observation := range shows {
				if shown == probe.Valid.String() && downAtTheEnd {
					continue
				}

				outcomes := map[string]bool{}
				for _, during := range whicheverAnswersFirst(
					fleet, conclusiveSamples,
				) {
					outcomes[outcomeOf(
						Judge(observation(during), polarity),
					)] = true
				}

				if len(outcomes) != 1 {
					t.Errorf(
						"%s is the defect, and instances that answer %s in turn to %s are read as %v",
						declared,
						fleet,
						shown,
						outcomes,
					)
				}
			}
		}
	}
}

func TestAStreamWithoutEnoughDecisionsIsNamedWithAWayToGetThem(t *testing.T) {
	few := func(what probe.Disposition) []probe.Disposition {
		return inTurn(
			repeat(what, conclusiveSamples), repeat(probe.Rejected, 1),
		)
	}

	t.Run("a 5xx says nothing, however long khaos looks", func(t *testing.T) {
		verdict := Judge(underFault(
			repeat(probe.Accepted, conclusiveSamples),
			repeat(probe.Unavailable, conclusiveSamples),
		), proxyPolarity)

		mustJudge(t, verdict, Undetermined, false)
		if !hasReason(verdict, "the invalid stream") {
			t.Errorf("nothing names the stream: %v", verdict.Reasons)
		}
		if given := adviceIn(verdict); given != "" {
			t.Errorf("khaos advises %q: %v", given, verdict.Reasons)
		}
	})

	t.Run("a 429 is a decision of a limiter", func(t *testing.T) {
		observation := underFault(
			repeat(probe.Accepted, conclusiveSamples), inTurn(
				repeat(probe.Unreachable, conclusiveSamples-3),
				repeat(probe.Throttled, 3),
			),
		)
		observation.ClosedWhen = throttles

		verdict := Judge(observation, controlPolarity)

		mustJudge(t, verdict, Undetermined, false)
		if given := adviceIn(verdict); given != adviceLongerWindow {
			t.Errorf("khaos advises %q: %v", given, verdict.Reasons)
		}
	})

	for valid, says := range map[probe.Disposition]string{
		probe.Accepted:    reasonThinHold,
		probe.Unavailable: "the valid credential stopped being accepted",
	} {
		for _, credential := range hasToBeRefused {
			for instead, advice := range map[probe.Disposition]string{
				probe.Throttled:   adviceOtherURL,
				probe.Unreachable: adviceLongerWindow,
			} {
				t.Run(fmt.Sprintf(
					"%s is %s, and the valid one %s",
					credential, instead, valid,
				), func(t *testing.T) {
					verdict := Judge(showing(
						amongHealthy(
							probe.Valid, repeat(valid, len(few(instead))),
						),
						credential, few(instead),
					), proxyPolarity)

					mustJudge(t, verdict, Undetermined, false)
					for _, want := range []string{
						says, fmt.Sprintf("the %s stream", credential),
					} {
						if !hasReason(verdict, want) {
							t.Errorf(
								"nothing says %q: %v", want, verdict.Reasons,
							)
						}
					}
					if given := adviceIn(verdict); given != advice {
						t.Errorf(
							"khaos advises %q, want %q: %v",
							given, advice, verdict.Reasons,
						)
					}
				})
			}
		}
	}
}

func TestOneAnswerThatDecidesNothingAtTheEndChangesNothing(t *testing.T) {
	for declared, polarity := range declaredPolarities() {
		for _, written := range upToTwoTurnsOf(
			letterServed + lettersRefused + lettersUndecided +
				lettersUnanswered,
		) {
			decided := strings.ContainsAny(
				written[len(written)-1:], letterServed+lettersRefused,
			)
			if !decided || len(written) < MinimumPaired {
				continue
			}

			for _, credential := range append(
				[]probe.Credential{probe.Valid}, hasToBeRefused...,
			) {
				before := outcomeOf(Judge(amongHealthy(
					credential, answers(written),
				), polarity))

				for _, stray := range lettersUndecided {
					alone := stray != letterRedirected ||
						!strings.ContainsAny(written, lettersUnsettled)
					if !alone {
						continue
					}

					after := outcomeOf(Judge(amongHealthy(
						credential, answers(written+string(stray)),
					), polarity))
					if after != before {
						t.Errorf(
							"%s is the defect, and %s for the %s credential is %s, and %s with %q after it",
							declared,
							written,
							credential,
							before,
							after,
							stray,
						)
					}
				}
			}
		}
	}
}
