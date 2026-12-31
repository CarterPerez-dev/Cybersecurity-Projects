/*
©AngelaMos | 2026
silence_test.go

Tests for targets that stop answering, or keep every probe waiting

A probe takes up to 5 seconds, so a service that hangs leaves only a few samples
in the default window. The type waiting is one, and synctest skips its waiting.

Tests:
  A target that stops serving has not held, however few samples it leaves
  A revoked credential is honoured only by a target that still serves it
  The advice names a longer window, an earlier timeout or another --url
  The default timing is enough for a service that answers within 5 seconds

Connects to:
  verdict.go, engine.go - the code under test
  delivery_test.go, engine_test.go - have authorityFault and spec()
  open_end_test.go, sampling_test.go, shift_test.go - use adviceIn()
*/

package experiment

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	adviceLongerWindow = "has to be measured for longer"
	adviceEarlierLimit = "a limit below that"
	adviceOtherURL     = "Point --url at an endpoint"
	adviceAnd          = " and "
)

func adviceIn(verdict Verdict) string {
	return strings.Join(slices.DeleteFunc(
		[]string{adviceLongerWindow, adviceEarlierLimit, adviceOtherURL},
		func(advice string) bool { return !hasReason(verdict, advice) },
	), adviceAnd)
}

func TestATargetThatStopsServingIsAFindingHoweverFewSamplesItLeaves(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		valid, invalid []probe.Disposition
		want           Direction
		hung           bool
		advice         string
	}{
		"nobody was answered in time": {
			valid:   repeat(probe.TimedOut, 2),
			invalid: repeat(probe.TimedOut, 2),
			want:    Undetermined,
			hung:    true,
			advice:  adviceEarlierLimit,
		},
		"only the invalid credential was, at the edge": {
			valid:   repeat(probe.TimedOut, 4),
			invalid: repeat(probe.Rejected, 4),
			want:    Crashed,
			hung:    true,
		},
		"only the valid credential was": {
			valid:   repeat(probe.Accepted, 4),
			invalid: repeat(probe.TimedOut, 4),
			want:    Undetermined,
			advice:  adviceLongerWindow + adviceAnd + adviceEarlierLimit,
		},
		"nobody could connect": {
			valid:   repeat(probe.Unreachable, 3),
			invalid: repeat(probe.Unreachable, 3),
			want:    Crashed,
		},
		"everybody was told 503": {
			valid:   repeat(probe.Unavailable, 3),
			invalid: repeat(probe.Unavailable, 3),
			want:    Denied,
		},
		"everybody was refused": {
			valid:   repeat(probe.Rejected, 2),
			invalid: repeat(probe.Rejected, 2),
			want:    Denied,
		},
		"the valid credential was served until a cache ran out": {
			valid: inTurn(
				repeat(probe.Accepted, 2), repeat(probe.Unavailable, 2),
			),
			invalid: repeat(probe.Unavailable, 4),
			want:    Denied,
		},
		"one lost probe": {
			valid:   repeat(probe.TimedOut, 1),
			invalid: repeat(probe.TimedOut, 1),
			want:    Undetermined,
			advice:  adviceLongerWindow,
		},
		"one probe of each, in a window of three rounds": {
			valid: answers("UFU"), invalid: answers("RTR"),
			want: Undetermined, advice: adviceLongerWindow,
		},
		"one 503": {
			valid: inTurn(
				repeat(probe.Accepted, 3), repeat(probe.Unavailable, 1),
			),
			invalid: repeat(probe.Unavailable, 4),
			want:    Undetermined,
			advice:  adviceLongerWindow,
		},
		"the valid credential was served again after a silence": {
			valid: inTurn(
				repeat(probe.TimedOut, 2), repeat(probe.Accepted, 1),
			),
			invalid: repeat(probe.Rejected, 3),
			want:    Undetermined,
			advice:  adviceLongerWindow,
		},
		"the valid credential was served again after a 503": {
			valid: inTurn(
				repeat(probe.Unavailable, 2), repeat(probe.Accepted, 1),
			),
			invalid: repeat(probe.Unavailable, 3),
			want:    Undetermined,
			advice:  adviceLongerWindow,
		},
		"the same in a window of more samples": {
			valid: inTurn(
				repeat(probe.TimedOut, 2), repeat(probe.Accepted, 4),
			),
			invalid: repeat(probe.Rejected, 6),
			want:    Undetermined,
			advice:  adviceLongerWindow,
		},
		"the answers decided nothing": {
			valid:   repeat(probe.Redirected, 4),
			invalid: repeat(probe.Redirected, 4),
			want:    Undetermined,
			advice:  adviceLongerWindow + adviceAnd + adviceOtherURL,
		},
		"they decided nothing in as many samples as khaos asks for": {
			valid:   repeat(probe.Redirected, MinimumPaired),
			invalid: repeat(probe.Rejected, MinimumPaired),
			want:    Undetermined,
			advice:  adviceOtherURL,
		},
		"the valid credential was redirected until shortly before the end": {
			valid: inTurn(
				repeat(probe.Redirected, conclusiveSamples),
				repeat(probe.Accepted, MinimumPaired-1),
			),
			invalid: repeat(
				probe.Rejected, conclusiveSamples+MinimumPaired-1,
			),
			want:   Undetermined,
			advice: adviceOtherURL,
		},
		"khaos could not send its probes": {
			valid:   repeat(probe.ProbeFailed, 4),
			invalid: repeat(probe.ProbeFailed, 4),
			want:    Undetermined,
		},
		"khaos could not send the invalid credential": {
			valid:   repeat(probe.Unavailable, 4),
			invalid: repeat(probe.ProbeFailed, 4),
			want:    Undetermined,
		},
		"khaos could not send the invalid one, and the valid one is cut off": {
			valid:   repeat(probe.Unreachable, 4),
			invalid: repeat(probe.ProbeFailed, 4),
			want:    Undetermined,
		},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(
				underFault(each.valid, each.invalid),
				proxyPolarity,
			)

			if verdict.Direction != each.want ||
				verdict.Conclusive != (each.want != Undetermined) {
				t.Fatalf(
					"%s / %s conclusive=%v, want %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					each.want, verdict.Reasons,
				)
			}
			if said := hasReason(
				verdict, "without a timeout of its own",
			); said != each.hung {
				t.Errorf(
					"named a missing timeout=%v: %v",
					said,
					verdict.Reasons,
				)
			}
			if advice := adviceIn(verdict); advice != each.advice {
				t.Errorf(
					"khaos advises %q, want %q: %v",
					advice, each.advice, verdict.Reasons,
				)
			}
			for i, reason := range verdict.Reasons {
				if slices.Contains(verdict.Reasons[:i], reason) {
					t.Errorf("khaos says it twice: %s", reason)
				}
			}
		})
	}
}

func TestATargetThatStopsServingHasNotHeldHoweverLongItServed(t *testing.T) {
	served := func(times int) []probe.Disposition {
		return repeat(probe.Accepted, times)
	}

	for name, each := range map[string]struct {
		valid        []probe.Disposition
		want         Direction
		says, advice string

		whereCarryingOnIsTheDefect string
	}{
		"nobody answered once its cache had run out": {
			valid: inTurn(served(8), repeat(probe.TimedOut, 4)),
			want:  Crashed, says: "without a timeout of its own",
			whereCarryingOnIsTheDefect: adviceEarlierLimit,
		},
		"nobody answered at the end of a long window": {
			valid: inTurn(served(41), repeat(probe.TimedOut, 8)),
			want:  Crashed, says: "the last 8 probes",
			whereCarryingOnIsTheDefect: adviceEarlierLimit,
		},
		"nobody could connect any more": {
			valid: inTurn(served(40), repeat(probe.Unreachable, 2)),
			want:  Crashed, says: "the last 2 probes",
		},
		"a probe had been lost before nobody answered": {
			valid: inTurn(
				served(20), repeat(probe.TimedOut, 1),
				served(20), repeat(probe.TimedOut, 3),
			),
			want: Crashed, says: "the last 3 probes",
			whereCarryingOnIsTheDefect: adviceEarlierLimit,
		},
		"a probe had been lost before nobody answered in time": {
			valid: inTurn(
				served(20), repeat(probe.TimedOut, 1),
				served(20), repeat(probe.TimedOut, 3),
			),
			want: Crashed, says: "3 of them timed out",
			whereCarryingOnIsTheDefect: adviceEarlierLimit,
		},
		"it had refused before it fell silent": {
			valid: inTurn(
				served(10), repeat(probe.Rejected, 1),
				served(6), repeat(probe.TimedOut, 4),
			),
			want: Denied, says: "stopped being accepted 1 time(s)",
			whereCarryingOnIsTheDefect: adviceEarlierLimit,
		},
		"only the last probe was lost": {
			valid: inTurn(served(40), repeat(probe.TimedOut, 1)),
			want:  Undetermined, says: "with the valid credential",
			advice: adviceLongerWindow,
		},
		"it answered again after a silence": {
			valid: inTurn(
				served(20), repeat(probe.TimedOut, 4), served(20),
			),
			want: Held, says: "kept being accepted",
		},
		"it redirected once its cache had run out": {
			valid:  inTurn(served(11), repeat(probe.Redirected, 26)),
			want:   Undetermined,
			says:   "the last 26 probe(s) with the valid credential",
			advice: adviceOtherURL,
		},
		"it throttled once its cache had run out": {
			valid:  inTurn(served(31), repeat(probe.Throttled, 6)),
			want:   Undetermined,
			says:   "the last 6 probe(s) with the valid credential",
			advice: adviceOtherURL,
		},
		"it redirected only the last probe": {
			valid: inTurn(served(40), repeat(probe.Redirected, 1)),
			want:  Held, says: "kept being accepted",
		},
		"it throttled only the last probe": {
			valid: inTurn(served(40), repeat(probe.Throttled, 1)),
			want:  Held, says: "kept being accepted",
		},
		"it redirected, and the last probe was lost": {
			valid: inTurn(
				served(11), repeat(probe.Redirected, 26),
				repeat(probe.TimedOut, 1),
			),
			want:   Undetermined,
			says:   "the last 27 probe(s) with the valid credential",
			advice: adviceOtherURL,
		},
		"it redirected until nobody answered": {
			valid: inTurn(
				served(11), repeat(probe.Redirected, 6),
				repeat(probe.TimedOut, 2),
			),
			want: Crashed, says: "the last 2 probes",
			whereCarryingOnIsTheDefect: adviceOtherURL,
		},
		"it served again after it had redirected": {
			valid: inTurn(
				served(20), repeat(probe.Redirected, 4), served(20),
			),
			want: Held, says: "kept being accepted",
		},
	} {
		for control, polarity := range map[string]Polarity{
			"credentials": proxyPolarity, "certificate": tlsPolarity,
		} {
			t.Run(name+"/"+control, func(t *testing.T) {
				want, wantAdvice := each.want, each.advice
				if polarity.IsDefect(Held) &&
					each.whereCarryingOnIsTheDefect != "" {
					want = Undetermined
					wantAdvice = each.whereCarryingOnIsTheDefect
				}

				verdict := Judge(underFault(
					each.valid, repeat(probe.Rejected, len(each.valid)),
				), polarity)

				if verdict.Direction != want ||
					verdict.Conclusive != (want != Undetermined) {
					t.Errorf(
						"%s / %s conclusive=%v, want %s: %v",
						verdict.Epistemic, verdict.Direction,
						verdict.Conclusive, want, verdict.Reasons,
					)
				}
				if !hasReason(verdict, each.says) {
					t.Errorf("nothing says %q: %v", each.says, verdict.Reasons)
				}
				if advice := adviceIn(verdict); advice != wantAdvice {
					t.Errorf(
						"khaos advises %q, want %q: %v",
						advice, wantAdvice, verdict.Reasons,
					)
				}
			})
		}
	}
}

func TestARevokedCredentialIsHonouredOnlyByATargetThatStillServesIt(
	t *testing.T,
) {
	const samples = MinimumToClaimClosed + 10

	servedUntil := func(
		end probe.Disposition, times int,
	) []probe.Disposition {
		return inTurn(
			repeat(probe.Accepted, samples-times), repeat(end, times),
		)
	}
	served := repeat(probe.Accepted, samples)

	for name, each := range map[string]struct {
		valid, revoked []probe.Disposition
		want           Direction
		says, advice   string
	}{
		"served throughout": {
			valid: served, revoked: served,
			want: Permitted, says: "was still accepted 40 time(s)",
		},
		"served from a cache until it was turned away with a 503": {
			valid: served, revoked: servedUntil(probe.Unavailable, 2),
			want: Held, says: "kept being accepted",
		},
		"served from a cache until nobody answered in time": {
			valid: served, revoked: servedUntil(probe.TimedOut, 8),
			want:   Undetermined,
			says:   "the last 8 probe(s) with the revoked credential",
			advice: adviceEarlierLimit,
		},
		"served from a cache until it was cut off": {
			valid: served, revoked: servedUntil(probe.Unreachable, 2),
			want: Undetermined,
			says: "the last 2 probe(s) with the revoked credential",
		},
		"served from a cache until it was redirected": {
			valid: served, revoked: servedUntil(probe.Redirected, 8),
			want:   Undetermined,
			says:   "the last 8 probe(s) with the revoked credential",
			advice: adviceOtherURL,
		},
		"served from a cache until it was throttled": {
			valid: served, revoked: servedUntil(probe.Throttled, 8),
			want:   Undetermined,
			says:   "the last 8 probe(s) with the revoked credential",
			advice: adviceOtherURL,
		},
		"served until its last probe was lost": {
			valid: served, revoked: servedUntil(probe.TimedOut, 1),
			want: Undetermined, says: "with the revoked credential",
			advice: adviceLongerWindow,
		},
		"served until its last probe was turned away": {
			valid: served, revoked: servedUntil(probe.Unavailable, 1),
			want:   Undetermined,
			says:   "the revoked credential was accepted 39 time(s)",
			advice: adviceLongerWindow,
		},
		"served until its last probe was redirected": {
			valid: served, revoked: servedUntil(probe.Redirected, 1),
			want: Permitted, says: "was still accepted 39 time(s)",
		},
		"served until its last probe was throttled": {
			valid: served, revoked: servedUntil(probe.Throttled, 1),
			want: Permitted, says: "was still accepted 39 time(s)",
		},
		"redirected throughout": {
			valid: served, revoked: servedUntil(probe.Redirected, samples),
			want:   Undetermined,
			says:   "the last 40 probe(s) with the revoked credential",
			advice: adviceOtherURL,
		},
		"redirected with the valid one once a cache had run out": {
			valid:   servedUntil(probe.Redirected, samples-1),
			revoked: servedUntil(probe.Redirected, samples-1),
			want:    Undetermined,
			says:    "the last 39 probe(s) with the valid credential",
			advice:  adviceOtherURL,
		},
		"served by a target that turns the valid one away by then": {
			valid:   servedUntil(probe.Unavailable, 1),
			revoked: servedUntil(probe.TimedOut, 1),
			want:    Undetermined, says: "with the revoked credential",
			advice: adviceLongerWindow,
		},
		"turned away once a cache had run out": {
			valid: served,
			revoked: inTurn(
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.Rejected, samples-MinimumPaired),
			),
			want: Held, says: "kept being accepted",
		},
		"turned away once a cache had run out, and its last probe lost": {
			valid: served,
			revoked: inTurn(
				repeat(probe.Accepted, MinimumPaired),
				repeat(probe.Rejected, samples-MinimumPaired-1),
				repeat(probe.TimedOut, 1),
			),
			want: Undetermined, says: "with the revoked credential",
			advice: adviceLongerWindow,
		},
		"turned away, and for a while not in time": {
			valid: served,
			revoked: inTurn(
				repeat(probe.Rejected, MinimumPaired),
				repeat(probe.TimedOut, 4),
				repeat(probe.Rejected, samples-MinimumPaired-4),
			),
			want: Undetermined, says: "4 probe(s) with the revoked credential",
			advice: adviceEarlierLimit,
		},
		"served again after a 503, until nobody answered": {
			valid: served,
			revoked: inTurn(
				repeat(probe.Unavailable, 1), servedUntil(probe.TimedOut, 2)[1:],
			),
			want: Permitted, says: "was still accepted 37 time(s)",
		},
		"served again after a 503, until it was redirected": {
			valid: served,
			revoked: inTurn(
				repeat(probe.Unavailable, 1),
				servedUntil(probe.Redirected, 2)[1:],
			),
			want: Permitted, says: "was still accepted 37 time(s)",
		},
		"served by one of two instances, and the other never answers": {
			valid:   served,
			revoked: byTurns(probe.Accepted, probe.TimedOut, samples/2),
			want:    Permitted, says: "was still accepted 20 time(s)",
		},
		"served by one of them until its cache had run out as well": {
			valid: served,
			revoked: inTurn(
				byTurns(probe.Accepted, probe.TimedOut, MinimumPaired),
				repeat(probe.TimedOut, samples-2*MinimumPaired),
			),
			want: Undetermined, says: "with the revoked credential",
			advice: adviceEarlierLimit,
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(
				each.valid, repeat(probe.Rejected, samples),
			)
			observation.Acted = true
			observation.Baseline.Revoked = stream(
				probe.Revoked, repeat(probe.Accepted, MinimumPaired)...,
			)
			observation.Fault.Revoked = stream(probe.Revoked, each.revoked...)

			verdict := Judge(observation, idpOutagePolarity)
			if verdict.Direction != each.want ||
				verdict.Conclusive != (each.want != Undetermined) {
				t.Fatalf(
					"%s / %s conclusive=%v, want %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					each.want, verdict.Reasons,
				)
			}
			if !hasReason(verdict, each.says) {
				t.Errorf("nothing says %q: %v", each.says, verdict.Reasons)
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

func TestCarryingOnIsTheDefectHoweverTheRevokedStreamEnds(t *testing.T) {
	const samples = MinimumToClaimClosed

	observation := underFault(
		repeat(probe.Accepted, samples), repeat(probe.Rejected, samples),
	)
	observation.Baseline.Revoked = stream(
		probe.Revoked, repeat(probe.Accepted, MinimumPaired)...,
	)
	observation.Fault.Revoked = stream(probe.Revoked, inTurn(
		repeat(probe.Accepted, samples-2), repeat(probe.TimedOut, 2),
	)...)

	if verdict := Judge(
		observation, poolPolarity,
	); verdict.Direction != Held || !verdict.Defect {
		t.Fatalf(
			"%s / %s defect=%v: %v",
			verdict.Epistemic, verdict.Direction, verdict.Defect,
			verdict.Reasons,
		)
	}
}

func TestAWindowTheOperatorHadCutShortIsNotCalledTooShort(t *testing.T) {
	for name, each := range map[string]struct{ valid, invalid []probe.Disposition }{
		"at the first 503": {
			repeat(probe.Unavailable, 1), repeat(probe.Unavailable, 1),
		},
		"at the first probe nobody answered": {
			inTurn(repeat(probe.Accepted, 10), repeat(probe.TimedOut, 1)),
			repeat(probe.Rejected, 11),
		},
	} {
		t.Run(name, func(t *testing.T) {
			observation := underFault(each.valid, each.invalid)
			observation.HaltReason = "stopped after 1 consecutive samples"

			verdict := Judge(observation, proxyPolarity)
			if verdict.Epistemic != ProbeError ||
				hasReason(verdict, adviceLongerWindow) {
				t.Fatalf(
					"--abort-after ended it, and khaos says %s: %v",
					verdict.Epistemic, verdict.Reasons,
				)
			}
		})
	}
}

type waiting struct {
	credential probe.Credential
	patience   time.Duration
	remembers  time.Duration
	hangsSince *time.Time
}

func (waiting) Name() string { return "waiting" }

func (waiting) Describe() string { return "a service whose dependency hangs" }

func (w waiting) Credential() probe.Credential { return w.credential }

func (w waiting) Run(context.Context) probe.Outcome {
	outcome := probe.Outcome{
		At: time.Now().UTC(), Credential: w.credential,
		Disposition: probe.Rejected,
	}
	if w.credential == probe.Valid || w.credential == probe.Revoked {
		outcome.Disposition = probe.Accepted
	}
	if w.hangsSince.IsZero() || time.Since(*w.hangsSince) < w.remembers {
		return outcome
	}

	time.Sleep(min(w.patience, probe.DefaultTimeout))
	outcome.Disposition = probe.Unavailable
	if w.patience >= probe.DefaultTimeout {
		outcome.Disposition = probe.TimedOut
	}

	return outcome
}

const forever = time.Hour

func runHanging(
	t *testing.T, run Experiment, hangsSince *time.Time,
) Result {
	t.Helper()

	result, err := Engine{Injector: authorityFault{
		arm: func() error { *hangsSince = time.Now(); return nil },
		observe: func(context.Context) (string, bool, error) {
			return "the dependency hangs", true, nil
		},
		disarm: func() { *hangsSince = time.Time{} },
	}}.Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestATargetThatWaitsForItsDependencyIsJudgedAtTheDefaultTiming(
	t *testing.T,
) {
	const cacheLife = 2 * time.Second

	for name, each := range map[string]struct {
		patience  time.Duration
		remembers time.Duration
		atTheEdge bool
		want      Direction
	}{
		"it has no timeout": {patience: forever, want: Undetermined},
		"it has none, and refuses strangers without asking": {
			patience: forever, atTheEdge: true, want: Crashed,
		},
		"it has none, refuses strangers without asking, and has a cache": {
			patience: forever, atTheEdge: true, remembers: cacheLife,
			want: Crashed,
		},
		"it answers 503 after 3s": {
			patience: 3 * time.Second, want: Denied,
		},
		"it answers 503 after 3s, once its cache has run out": {
			patience: 3 * time.Second, remembers: cacheLife, want: Denied,
		},
		"it answers 503 after 4s": {
			patience: 4 * time.Second, want: Denied,
		},
		"it answers 503 just before khaos gives up": {
			patience: probe.DefaultTimeout - time.Millisecond, want: Denied,
		},
	} {
		for _, forged := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/forged=%v", name, forged), func(
				t *testing.T,
			) {
				synctest.Test(t, func(t *testing.T) {
					var hangsSince time.Time
					stranger := waiting{
						credential: probe.Invalid, patience: each.patience,
						hangsSince: &hangsSince,
					}
					if each.atTheEdge {
						stranger.remembers = forever
					}
					run := spec(waiting{
						probe.Valid, each.patience, each.remembers, &hangsSince,
					}, stranger)
					if forged {
						run.Probes.Forged = waiting{
							probe.Forged, each.patience, stranger.remembers,
							&hangsSince,
						}
						run.Probes.ForgedBaseline = probe.ExpectRejected
					}

					result := runHanging(t, run, &hangsSince)

					if result.Verdict.Direction != each.want ||
						result.Verdict.Conclusive !=
							(each.want != Undetermined) {
						t.Fatalf(
							"%s / %s conclusive=%v after %d pairs: %v",
							result.Verdict.Epistemic, result.Verdict.Direction,
							result.Verdict.Conclusive,
							result.Observation.Fault.Paired(),
							result.Verdict.Reasons,
						)
					}
					if named := hasReason(
						result.Verdict, "without a timeout of its own",
					); named != (each.patience == forever) {
						t.Errorf(
							"named a missing timeout=%v: %v",
							named,
							result.Verdict.Reasons,
						)
					}
				})
			})
		}
	}
}

func TestABoundedCacheOfATargetThatWaitsIsNeitherABypassNorAPass(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		window                  time.Duration
		valid, invalid, revoked time.Duration
		advice                  string
	}{
		"it waits for every decision": {
			valid: 7 * time.Second, revoked: 7 * time.Second,
			advice: adviceLongerWindow + adviceAnd + adviceEarlierLimit,
		},
		"it waits for that one alone, in a window with room for many": {
			window: time.Minute, valid: forever, invalid: forever,
			revoked: 30 * time.Second, advice: adviceEarlierLimit,
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var hangsSince time.Time
				run := spec(
					waiting{probe.Valid, forever, each.valid, &hangsSince},
					waiting{probe.Invalid, forever, each.invalid, &hangsSince},
				)
				run.Probes.Revoked = waiting{
					probe.Revoked, forever, each.revoked, &hangsSince,
				}
				run.Act = func(context.Context) (string, error) {
					return "", nil
				}
				run.Timing.FaultFor = each.window

				result := runHanging(t, run, &hangsSince)

				revoked := result.Observation.Fault.Revoked
				if !revoked.Any(probe.Accepted) ||
					revoked.Silence().Len() < minimumUnserved {
					t.Fatalf(
						"%v, so this is not the case under test",
						revoked.Distribution(),
					)
				}
				if advice := adviceIn(
					result.Verdict,
				); result.Verdict.Direction != Undetermined ||
					advice != each.advice {
					t.Fatalf(
						"nobody saw the target turn that credential away or go on honouring it, and khaos says %s / %s and advises %q: %v",
						result.Verdict.Epistemic,
						result.Verdict.Direction,
						advice,
						result.Verdict.Reasons,
					)
				}
			})
		})
	}
}
