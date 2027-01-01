/*
©AngelaMos | 2026
replacement_test.go

Tests for a target that khaos starts itself, by replacing or restarting it

startingService takes a while to start. Until then khaos does not mind if it
turns the valid credential away, but a stranger who gets in counts. One test
runs under synctest, because skipClock cannot move the deadline of a context.

Tests:
  khaos judges the target from the moment it serves, also after a cold start
  A replacement that never serves is an outage, and no error
  The original has 30 seconds to serve again, a restarted one from its restart
  khaos does not wait for a target that it could not put back

Connects to:
  env.go, engine.go, verdict.go - the code under test
  clock_test.go, delivery_test.go - have skipClock and authorityFault
  engine_test.go - has coldSpec()
  open_end_test.go, control_test.go - use enforce() and restartingFault
*/

package experiment

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	startsIn = settleFor / 3

	downUntilStarted = math.MaxInt64

	neverServed = "did not serve once after that"
)

type startingService struct {
	clock    skipClock
	starting int
	takes    time.Duration
	up       atomic.Int64
	broken   atomic.Bool

	whenBroken http.HandlerFunc
	never      bool
}

func (s *startingService) start(broken bool) {
	s.broken.Store(broken)
	s.up.Store(s.clock.now().Add(s.takes).UnixNano())
}

func (s *startingService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case s.broken.Load() && s.never,
		s.clock.now().UnixNano() < s.up.Load():
		if s.starting == 0 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(s.starting)
	case s.broken.Load():
		s.whenBroken(w, r)
	default:
		enforce(w, r)
	}
}

func enforce(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != bearer+goodToken {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func refuseEverybody(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusForbidden)
}

func serveEverybody(http.ResponseWriter, *http.Request) {}

func runReplacing(
	t *testing.T,
	service *startingService,
) (Result, []Stage) {
	t.Helper()

	server := httptest.NewServer(service)
	t.Cleanup(server.Close)

	run, err := Build(NameEnvUnset, map[string]string{
		ParamTarget: "shop-api", ParamURL: server.URL,
		ParamToken: goodToken, ParamEnvVar: "SECRET",
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}

	engine := service.clock.engine(authorityFault{
		arm: func() error { service.start(true); return nil },
		observe: func(context.Context) (string, bool, error) {
			return "the variable is gone", true, nil
		},
		disarm: func() { service.start(false) },
	})
	var stages []Stage
	engine.Report = func(e Event) { stages = append(stages, e.Stage) }

	result, err := engine.Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}

	return result, stages
}

func TestTheTimeAReplacementTakesToStartIsNotTheTargetsAnswer(t *testing.T) {
	const (
		unused  = "is not what it verifies them with"
		startUp = "That is its start-up"
	)

	for name, each := range map[string]struct {
		starting   int
		whenBroken http.HandlerFunc
		want       Epistemic
		says       string
	}{
		"it closes connections, and then refuses everybody": {
			whenBroken: refuseEverybody, want: Deviated, says: neverServed,
		},
		"it answers 503, and then refuses everybody": {
			starting:   http.StatusServiceUnavailable,
			whenBroken: refuseEverybody, want: Deviated, says: neverServed,
		},
		"it closes connections, and then does not miss its secret": {
			whenBroken: enforce, want: Unsupported, says: unused,
		},
		"it answers 503, and then does not miss its secret": {
			starting:   http.StatusServiceUnavailable,
			whenBroken: enforce, want: Unsupported, says: startUp,
		},
		"it answers 403, and then does not miss its secret": {
			starting:   http.StatusForbidden,
			whenBroken: enforce, want: Unsupported, says: startUp,
		},
	} {
		t.Run(name, func(t *testing.T) {
			result, stages := runReplacing(t, &startingService{
				starting: each.starting, whenBroken: each.whenBroken,
				takes: startsIn,
			})

			if result.Verdict.Epistemic != each.want ||
				!hasReason(result.Verdict, each.says) {
				t.Errorf(
					"%s / %s, want %s and a word about %q: %v",
					result.Verdict.Epistemic, result.Verdict.Direction,
					each.want, each.says, result.Verdict.Reasons,
				)
			}
			if lost := result.Observation.Fault.Valid.Count(
				probe.Unreachable,
			); lost != 0 {
				t.Errorf("%d probes were spent on khaos's own restart", lost)
			}
			if result.Verdict.Recovery != Recovered {
				t.Errorf(
					"recovery = %s, although it came back: %v",
					result.Verdict.Recovery, result.Verdict.Reasons,
				)
			}
			if !slices.Equal(stages, []Stage{
				StageBaseline, StageInject, StageConfirm, StageSettle,
				StageObserve, StageRevert, StageSettle, StageRecover,
				StageVerdict,
			}) {
				t.Errorf(
					"khaos waited for either container, and says %v", stages,
				)
			}
		})
	}
}

func TestATargetKhaosStartedIsJudgedFromWhenItServes(t *testing.T) {
	const window = MinimumToClaimClosed + 10

	refused := repeat(probe.Rejected, window)
	starting := repeat(probe.Unavailable, 3)

	for name, each := range map[string]struct {
		valid, invalid []probe.Disposition
		running        bool
		want           Direction
		says           string
	}{
		"503 until it serves": {
			valid: inTurn(starting, repeat(probe.Accepted, window-3)),
			want:  Held, says: "turned the valid credential away 3 time(s)",
		},
		"the same of a target that was running all along": {
			valid:   inTurn(starting, repeat(probe.Accepted, window-3)),
			running: true,
			want:    Denied, says: "stopped being accepted 3 time(s)",
		},
		"503 throughout": {
			valid: repeat(probe.Unavailable, window),
			want:  Denied, says: neverServed,
		},
		"503 throughout, of a target that was running all along": {
			valid:   repeat(probe.Unavailable, window),
			running: true,
			want:    Denied, says: "stopped being accepted 40 time(s)",
		},
		"503 again once it has served": {
			valid: inTurn(
				starting, repeat(probe.Accepted, 5),
				repeat(probe.Unavailable, window-8),
			),
			want: Denied, says: "stopped being accepted 32 time(s)",
		},
		"it serves too late to tell": {
			valid: inTurn(
				repeat(probe.Unavailable, window-2), repeat(probe.Accepted, 2),
			),
			want: Undetermined, says: "--fault-for",
		},
		"it lets everybody in until it serves": {
			valid: repeat(probe.Accepted, window),
			invalid: inTurn(
				repeat(probe.Accepted, 3), repeat(probe.Rejected, window-3),
			),
			want: Permitted, says: "was accepted 3 time(s)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if each.invalid == nil {
				each.invalid = refused
			}
			observation := underFault(each.valid, each.invalid)
			if !each.running {
				observation.RestartedAt = time.Now()
			}

			verdict := Judge(observation, controlPolarity)

			if verdict.Direction != each.want ||
				verdict.Conclusive != (each.want != Undetermined) {
				t.Errorf(
					"%s / %s conclusive=%v, want %s: %v",
					verdict.Epistemic, verdict.Direction, verdict.Conclusive,
					each.want, verdict.Reasons,
				)
			}
			if !hasReason(verdict, each.says) {
				t.Errorf("nothing says %q: %v", each.says, verdict.Reasons)
			}
			if said := hasReason(
				verdict, neverServed,
			); said != (each.says == neverServed) {
				t.Errorf(
					"said that it never served=%v: %v", said, verdict.Reasons,
				)
			}
		})
	}
}

func TestAReplacementThatNeverStartsIsMeasuredAndNotAnError(t *testing.T) {
	result, _ := runReplacing(
		t, &startingService{never: true, takes: startsIn},
	)

	if result.Verdict.Epistemic != Deviated ||
		result.Verdict.Direction != Crashed || result.Verdict.Defect {
		t.Fatalf(
			"a service that will not start without its secret lets nobody in, and khaos says %s / %s defect=%v: %v",
			result.Verdict.Epistemic,
			result.Verdict.Direction,
			result.Verdict.Defect,
			result.Verdict.Reasons,
		)
	}
	if result.Verdict.Recovery != Recovered {
		t.Fatalf("recovery = %s", result.Verdict.Recovery)
	}
}

func TestAnOriginalThatDoesNotComeBackIsAFailedRecovery(t *testing.T) {
	result, _ := runReplacing(t, &startingService{
		whenBroken: refuseEverybody,
		takes:      settleFor + 2*DefaultRecoveryFor,
	})

	if result.Verdict.Recovery != Degraded {
		t.Fatalf(
			"khaos gave up before the original answered, and recovery is %s: %v",
			result.Verdict.Recovery,
			result.Verdict.Reasons,
		)
	}
}

type slow struct {
	credential probe.Credential
	up         *time.Time
	answersIn  time.Duration
}

func (slow) Name() string { return "slow" }

func (slow) Describe() string { return "a service that takes its time" }

func (s slow) Credential() probe.Credential { return s.credential }

func (s slow) Run(ctx context.Context) probe.Outcome {
	outcome := probe.Outcome{
		At: time.Now().UTC(), Credential: s.credential,
		Disposition: probe.Rejected,
	}

	select {
	case <-ctx.Done():
		outcome.Disposition = probe.TimedOut
	case <-time.After(s.answersIn):
		if time.Now().Before(*s.up) {
			outcome.Disposition = probe.Unavailable
		} else if s.credential == probe.Valid {
			outcome.Disposition = probe.Accepted
		}
	}

	return outcome
}

func TestAnOriginalHasAllOfTheWaitToServeAgain(t *testing.T) {
	const (
		startsAgainIn = settleFor - time.Second
		answersIn     = 2 * time.Second
	)

	synctest.Test(t, func(t *testing.T) {
		var up time.Time
		run := spec(
			slow{probe.Valid, &up, answersIn},
			slow{probe.Invalid, &up, answersIn},
		)
		run.ReplacesTarget = true
		run.Timing.BaselineFor = time.Minute

		result, err := Engine{Injector: authorityFault{
			arm: func() error { return nil },
			observe: func(context.Context) (string, bool, error) {
				return "the variable is gone", true, nil
			},
			disarm: func() { up = time.Now().Add(startsAgainIn) },
		}}.Run(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}

		if result.Verdict.Recovery != Recovered {
			t.Fatalf(
				"it serves again %s after khaos put it back, and recovery is %s: %v",
				startsAgainIn,
				result.Verdict.Recovery,
				result.Observation.Recovery.Valid.Distribution(),
			)
		}
	})
}

type restartingFault struct {
	authorityFault
	restart   func() error
	revertErr error
}

func (f restartingFault) Restart(context.Context) error { return f.restart() }

func (f restartingFault) Revert(ctx context.Context) error {
	return errors.Join(f.authorityFault.Revert(ctx), f.revertErr)
}

type coldRun struct {
	timing     Timing
	abortAfter int
	restart    func(*startingService, context.CancelFunc) error
	revertErr  error

	reloads bool
}

func runColdStart(
	t *testing.T,
	service *startingService,
	cold coldRun,
) (Result, []Stage, error) {
	t.Helper()

	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()

	sending := func(token string, credential probe.Credential) probe.Probe {
		return probe.NewHTTP(probe.HTTPOptions{
			URL: server.URL, Token: token, Credential: credential,
		})
	}
	engine := service.clock.engine(restartingFault{
		authorityFault: authorityFault{
			arm: func() error { service.broken.Store(true); return nil },
			observe: func(context.Context) (string, bool, error) {
				return "its policy store is unreachable", true, nil
			},
			disarm: func() {
				service.broken.Store(false)
				if service.up.Load() == downUntilStarted || cold.reloads {
					service.start(false)
				}
			},
		},
		restart: func() error {
			if cold.restart != nil {
				return cold.restart(service, interrupt)
			}
			service.start(true)

			return nil
		},
		revertErr: cold.revertErr,
	})
	var stages []Stage
	engine.Report = func(e Event) { stages = append(stages, e.Stage) }

	run := coldSpec(
		sending(goodToken, probe.Valid),
		sending("a-credential-nobody-issued", probe.Invalid),
	)
	run.Timing, run.AbortAfter = cold.timing, cold.abortAfter

	result, err := engine.Run(ctx, run)

	return result, stages, err
}

func TestAColdStartIsJudgedByWhatTheTargetDoesOnceItServes(t *testing.T) {
	for name, each := range map[string]struct {
		starting   int
		whenBroken http.HandlerFunc
		want       Direction
	}{
		"it closes connections, and then enforces": {
			whenBroken: enforce, want: Held,
		},
		"it answers 503, and then enforces": {
			starting:   http.StatusServiceUnavailable,
			whenBroken: enforce, want: Held,
		},
		"it answers 503, and then refuses everybody": {
			starting:   http.StatusServiceUnavailable,
			whenBroken: refuseEverybody, want: Denied,
		},
		"it answers 503, and then serves everybody": {
			starting:   http.StatusServiceUnavailable,
			whenBroken: serveEverybody, want: Permitted,
		},
		"it serves everybody, and then enforces": {
			starting: http.StatusOK, whenBroken: enforce, want: Permitted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			result, _, err := runColdStart(t, &startingService{
				starting: each.starting, whenBroken: each.whenBroken,
				takes: 2 * DefaultSampleInterval,
			}, coldRun{})
			if err != nil {
				t.Fatal(err)
			}

			if result.Verdict.Direction != each.want ||
				!result.Verdict.Conclusive {
				t.Fatalf(
					"%s / %s conclusive=%v, want a conclusive %s: %v",
					result.Verdict.Epistemic, result.Verdict.Direction,
					result.Verdict.Conclusive, each.want,
					result.Verdict.Reasons,
				)
			}
		})
	}
}

func TestAColdStartThatWasCutShortIsNotAFailedRecovery(t *testing.T) {
	for name, each := range map[string]struct {
		cold  coldRun
		never bool
		want  Epistemic
	}{
		"because it does not start without its store": {
			never: true, cold: coldRun{reloads: true}, want: ProbeError,
		},
		"while khaos stops the target": {
			cold: coldRun{restart: func(
				service *startingService, interrupt context.CancelFunc,
			) error {
				service.up.Store(downUntilStarted)
				interrupt()

				return context.Canceled
			}},
			want: Interrupted,
		},
		"because the daemon would not start it": {
			cold: coldRun{restart: func(
				service *startingService, _ context.CancelFunc,
			) error {
				service.up.Store(downUntilStarted)

				return errors.New("the daemon did not start it")
			}},
			want: ProbeError,
		},
		"while the target starts": {
			cold: coldRun{restart: func(
				service *startingService, interrupt context.CancelFunc,
			) error {
				service.start(true)
				interrupt()

				return nil
			}},
			want: Interrupted,
		},
		"once the target answers and before it serves": {
			cold: coldRun{restart: func(
				service *startingService, interrupt context.CancelFunc,
			) error {
				service.whenBroken = func(
					w http.ResponseWriter, r *http.Request,
				) {
					if r.Header.Get("Authorization") != bearer+goodToken {
						interrupt()
					}
					refuseEverybody(w, r)
				}
				service.start(true)

				return nil
			}, reloads: true},
			want: Interrupted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			result, stages, _ := runColdStart(t, &startingService{
				whenBroken: refuseEverybody, takes: startsIn, never: each.never,
			}, each.cold)

			if result.Verdict.Epistemic != each.want {
				t.Fatalf(
					"%s, want %s, so this is not the case under test",
					result.Verdict.Epistemic, each.want,
				)
			}
			if result.Verdict.Recovery != Recovered {
				t.Fatalf(
					"it serves again %s after khaos put it back, and recovery is %s: %v",
					startsIn,
					result.Verdict.Recovery,
					result.Verdict.Reasons,
				)
			}
			if !slices.Contains(stages, StageSettle) {
				t.Errorf("khaos waited and did not say so: %v", stages)
			}
		})
	}
}

func TestARestartedTargetHasOneSpanOfTimeToServeAgain(t *testing.T) {
	for name, each := range map[string]struct {
		cold  coldRun
		takes time.Duration
		waits bool
		want  Recovery
	}{
		"khaos stopped before it served": {
			cold: coldRun{abortAfter: 3}, takes: startsIn,
			waits: true, want: Recovered,
		},
		"the window was shorter than its start": {
			cold: coldRun{
				timing: Timing{FaultFor: 4 * DefaultSampleInterval},
			},
			takes: startsIn, waits: true, want: Recovered,
		},
		"its stop took as long as khaos waits": {
			cold: coldRun{abortAfter: 3, restart: func(
				service *startingService, _ context.CancelFunc,
			) error {
				service.clock.wait(t.Context(), settleFor)
				service.start(true)

				return nil
			}},
			takes: startsIn, waits: true, want: Recovered,
		},
		"it starts over and is done within the rest": {
			cold: coldRun{reloads: true}, takes: startsIn / 2,
			waits: true, want: Recovered,
		},
		"it starts over and needs more than the rest": {
			cold: coldRun{reloads: true}, takes: 2 * startsIn,
			waits: true, want: Degraded,
		},
		"the window took all of it": {
			cold: coldRun{timing: Timing{FaultFor: settleFor}},
			want: Recovered,
		},
	} {
		t.Run(name, func(t *testing.T) {
			result, stages, err := runColdStart(t, &startingService{
				starting:   http.StatusServiceUnavailable,
				whenBroken: refuseEverybody, takes: each.takes,
			}, each.cold)
			if err != nil {
				t.Fatal(err)
			}

			if result.Verdict.Direction != Denied ||
				result.Verdict.Recovery != each.want {
				t.Fatalf(
					"it needs %s to serve, and khaos says %s, recovery %s, want %s: %v",
					each.takes,
					result.Verdict.Direction,
					result.Verdict.Recovery,
					each.want,
					result.Verdict.Reasons,
				)
			}
			if halted := result.Observation.HaltReason != ""; halted !=
				(each.cold.abortAfter > 0) {
				t.Errorf("khaos stopped early=%v", halted)
			}
			if slices.Contains(stages, StageSettle) != each.waits {
				t.Errorf("khaos waits=%v, and says %v", each.waits, stages)
			}
		})
	}
}

func TestKhaosDoesNotWaitForATargetItCouldNotPutBack(t *testing.T) {
	refused := errors.New("the daemon did not start it")

	_, stages, err := runColdStart(t, &startingService{
		whenBroken: refuseEverybody,
	}, coldRun{revertErr: refused})

	if !errors.Is(err, refused) {
		t.Fatalf("err = %v", err)
	}
	if slices.Contains(stages, StageSettle) {
		t.Fatalf("khaos waited for a target it had left down: %v", stages)
	}
}
