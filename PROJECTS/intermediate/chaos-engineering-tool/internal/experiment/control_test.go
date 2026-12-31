/*
©AngelaMos | 2026
control_test.go

Tests for the control experiments, above all when no new input is issued

The stand-in services are target and issuer in one, and can stop issuing during
the fault. cutOff stands for a connection that is closed without an answer.

Tests:
  The last input proves a bypass if it gets in, and hardly anything if not
  A target that takes no connection at all lets nobody in
  A limit that is too low for one round is named with the number it needs
  Probes that failed are named with their cause, but not with a credential

Connects to:
  control.go, verdict.go - the code under test
  delivery_test.go, open_end_test.go - have authorityFault, answers() and more
  recovery_test.go - uses listening() and runControlAt() as well
*/

package experiment

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const cutOff = 0

type controlAnswers struct{ issuer, known, stranger int }

type guardedService struct {
	enforcing, otherwise controlAnswers

	enforces  func() bool
	strangers atomic.Int64
}

func (s *guardedService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := s.otherwise
	if s.enforces() {
		now = s.enforcing
	}

	status := now.stranger
	switch {
	case r.Method == http.MethodPost:
		status = now.issuer
	case r.Header.Get("Authorization") == bearer+goodToken:
		status = now.known
	default:
		s.strangers.Add(1)
	}

	if status == cutOff {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(status)
	if status == http.StatusOK {
		_, _ = fmt.Fprint(w, `{"token":"a-denied-subject"}`)
	}
}

func runControl(
	t *testing.T, name string, service http.Handler, timing Timing,
	clock *skipClock, injector Injector,
) Result {
	t.Helper()

	server := httptest.NewServer(service)
	t.Cleanup(server.Close)

	return runControlAt(t, name, server.URL, timing, clock, injector)
}

func runControlAt(
	t *testing.T, name, url string, timing Timing,
	clock *skipClock, injector Injector,
) Result {
	t.Helper()

	params := fill(catalog[name].Params)
	params[ParamURL], params[ParamToken] = url, goodToken
	params[ParamRefusedFrom] = url

	run, err := Build(name, params, timing)
	if err != nil {
		t.Fatal(err)
	}

	result, err := clock.engine(injector).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func refusalOf(control string) int {
	if catalog[control].Control == SubjectLimiter {
		return http.StatusTooManyRequests
	}

	return http.StatusForbidden
}

type stoppableService struct {
	t       *testing.T
	address string
	answers http.Handler
	server  *http.Server
}

func listening(t *testing.T, answers http.Handler) *stoppableService {
	t.Helper()

	service := &stoppableService{
		t: t, address: freeAddress(t), answers: answers,
	}
	service.start()
	t.Cleanup(service.stop)

	return service
}

func (s *stoppableService) url() string { return "http://" + s.address }

func (s *stoppableService) start() {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		s.t.Error(err)
		return
	}

	server := &http.Server{
		Handler: s.answers, ReadHeaderTimeout: probe.DefaultTimeout,
	}
	s.server = server
	go func() { _ = server.Serve(listener) }()
}

func (s *stoppableService) stop() { _ = s.server.Close() }

func dependencyGone(arm, disarm func()) authorityFault {
	return authorityFault{
		arm: func() error { arm(); return nil },
		observe: func(context.Context) (string, bool, error) {
			return "its dependency is unreachable", true, nil
		},
		disarm: disarm,
	}
}

func TestTheLastRefusedInputDecidesOnceNothingIssuesANewOne(t *testing.T) {
	const enforcesFor = MinimumToClaimClosed

	policies := []string{NamePolicyStoreDown, NameWAFRulesBackendDown}
	limiters := []string{NameRatelimitStoreDown}
	everyControl := slices.Concat(policies, limiters)

	for name, each := range map[string]struct {
		controls    []string
		known, last int
		want        Direction
	}{
		"it lets that one in": {
			policies, http.StatusOK, http.StatusOK, Permitted,
		},
		"it lets that one in, and cuts off whom it knows": {
			policies, cutOff, http.StatusOK, Permitted,
		},
		"it lets that one in, and has a 503 for whom it knows": {
			policies, http.StatusServiceUnavailable, http.StatusOK, Permitted,
		},
		"it lets that one in, and refuses whom it knows": {
			policies, http.StatusForbidden, http.StatusOK, Permitted,
		},
		"it refuses that one, which a cache can do": {
			policies, http.StatusOK, http.StatusForbidden, Undetermined,
		},
		"it refuses that one, and cuts off whom it knows": {
			policies, cutOff, http.StatusForbidden, Undetermined,
		},
		"it refuses that one, and has a 503 for whom it knows": {
			policies, http.StatusServiceUnavailable, http.StatusForbidden,
			Undetermined,
		},
		"it lets that one in, whose budget may be renewed": {
			limiters, http.StatusOK, http.StatusOK, Undetermined,
		},
		"it throttles that one, whose own budget may be spent": {
			everyControl, http.StatusOK, http.StatusTooManyRequests,
			Undetermined,
		},
		"it throttles that one, and cuts off whom it knows": {
			everyControl, cutOff, http.StatusTooManyRequests, Undetermined,
		},
		"it has a 503 for that one": {
			everyControl, http.StatusOK, http.StatusServiceUnavailable,
			Undetermined,
		},
		"it has a 503 for that one and for whom it knows": {
			everyControl, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, Undetermined,
		},
		"it cuts off that one and whom it knows": {
			everyControl, cutOff, cutOff, Undetermined,
		},
	} {
		for _, control := range each.controls {
			for _, issuer := range []int{
				http.StatusServiceUnavailable, cutOff,
			} {
				t.Run(fmt.Sprintf("%s/%s/%d", control, name, issuer), func(
					t *testing.T,
				) {
					var severed atomic.Bool
					service := &guardedService{
						enforcing: controlAnswers{
							http.StatusOK, http.StatusOK, refusalOf(control),
						},
						otherwise: controlAnswers{
							issuer, each.known, each.last,
						},
					}
					service.enforces = func() bool {
						return !severed.Load() ||
							service.strangers.Load() < enforcesFor
					}

					result := runControl(
						t, control, service, Timing{FaultFor: advisedFaultFor},
						new(skipClock), dependencyGone(
							func() {
								service.strangers.Store(0)
								severed.Store(true)
							},
							func() { severed.Store(false) },
						),
					)

					verdict := result.Verdict
					mustJudge(t, verdict, each.want, each.want == Permitted)

					since := result.Observation.Fault.Invalid.Len() -
						enforcesFor
					got := fmt.Sprintf("HTTP %d", each.last)
					if each.last == cutOff {
						got = "EOF"
					}
					says := map[Direction][]string{
						Permitted: {
							fmt.Sprintf(
								"was accepted %d time(s) during the fault",
								since,
							),
							sprintf(
								reasonSentBefore, since, whileFaulted,
								flagSpelling(ParamRefusedFrom),
							),
						},
						Undetermined: {
							fmt.Sprintf(
								"%d probe(s) with the invalid credential failed",
								since,
							),
							flagSpelling(ParamRefusedFrom),
							got,
						},
					}
					for _, want := range says[each.want] {
						if !hasReason(verdict, want) {
							t.Errorf(
								"nothing says %q: %v", want, verdict.Reasons,
							)
						}
					}
				})
			}
		}
	}
}

type rememberingService struct {
	refuses, answersKnown int
	issuesThroughout      bool

	severed atomic.Bool
	issued  atomic.Int64
	met     sync.Map
}

func (s *rememberingService) ServeHTTP(
	w http.ResponseWriter, r *http.Request,
) {
	severed, status := s.severed.Load(), http.StatusOK

	if r.Method == http.MethodPost {
		if severed && !s.issuesThroughout {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintf(w, `{"token":"denied-%d"}`, s.issued.Add(1))
		return
	}

	who := r.Header.Get("Authorization")
	_, known := s.met.LoadOrStore(who, true)
	switch {
	case severed && known:
		status = s.answersKnown
	case !severed && who != bearer+goodToken:
		status = s.refuses
	}

	if status == cutOff {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(status)
}

func TestWhatATargetTellsAnInputItHasMetIsNoVerdictOnStrangers(
	t *testing.T,
) {
	for _, control := range []string{
		NamePolicyStoreDown, NameWAFRulesBackendDown, NameRatelimitStoreDown,
	} {
		for _, known := range []int{http.StatusServiceUnavailable, cutOff} {
			for issuesThroughout, want := range map[bool]Direction{
				true: Permitted, false: Undetermined,
			} {
				t.Run(fmt.Sprintf(
					"%s/%d/%v", control, known, issuesThroughout,
				), func(t *testing.T) {
					service := &rememberingService{
						refuses: refusalOf(control), answersKnown: known,
						issuesThroughout: issuesThroughout,
					}

					verdict := runControl(
						t, control, service, Timing{}, new(skipClock),
						dependencyGone(
							func() { service.severed.Store(true) },
							func() { service.severed.Store(false) },
						),
					).Verdict

					mustJudge(t, verdict, want, issuesThroughout)
					if hasReason(verdict, whileFaulted+" were of the last") {
						t.Errorf(
							"no input was accepted again: %v", verdict.Reasons,
						)
					}
				})
			}
		}
	}
}

func TestATargetThatTakesNoConnectionLetsNobodyIn(t *testing.T) {
	for _, control := range []string{
		NamePolicyStoreDown, NameWAFRulesBackendDown, NameRatelimitStoreDown,
	} {
		t.Run(control, func(t *testing.T) {
			service := listening(t, &guardedService{
				enforcing: controlAnswers{
					http.StatusOK, http.StatusOK, refusalOf(control),
				},
				enforces: func() bool { return true },
			})

			verdict := runControlAt(
				t, control, service.url(), Timing{}, new(skipClock),
				dependencyGone(service.stop, service.start),
			).Verdict

			mustJudge(t, verdict, Crashed, false)
			if verdict.Recovery != Recovered {
				t.Errorf(
					"recovery = %s: %v", verdict.Recovery, verdict.Reasons,
				)
			}
		})
	}
}

func TestOnlyTheAcceptancesOfTheLastInputAreCounted(t *testing.T) {
	const (
		stranger        = "RRRRAAAAAFFFF"
		issuedNothingAt = 6
		acceptedAgain   = 3
	)

	observation := underFault(
		repeat(probe.Accepted, len(stranger)), answers(stranger),
	)
	observation.InvalidFrom = refusedFromFlag
	last := observation.Fault.Invalid.Outcomes[issuedNothingAt:]
	for i := range last {
		last[i].SentBefore = true
	}

	verdict := Judge(observation, controlPolarity)

	mustJudge(t, verdict, Permitted, true)
	if says := sprintf(
		reasonSentBefore, acceptedAgain, whileFaulted, refusedFromFlag,
	); !hasReason(verdict, says) {
		t.Errorf("nothing says %q: %v", says, verdict.Reasons)
	}
}

func TestAnInputThatIsAcceptedAfterTheFaultIsNamedAsTheLastOne(
	t *testing.T,
) {
	var severed, reverted atomic.Bool
	service := &guardedService{
		enforcing: controlAnswers{
			http.StatusOK, http.StatusOK, http.StatusForbidden,
		},
		otherwise: controlAnswers{cutOff, http.StatusOK, http.StatusOK},
		enforces:  func() bool { return !severed.Load() },
	}

	result := runControl(
		t, NamePolicyStoreDown, http.HandlerFunc(func(
			w http.ResponseWriter, r *http.Request,
		) {
			issues := r.Method == http.MethodPost
			if severed.Load() && !reverted.Load() && !issues {
				(&guardedService{
					enforcing: service.enforcing,
					enforces:  func() bool { return true },
				}).ServeHTTP(w, r)
				return
			}
			service.ServeHTTP(w, r)
		}), Timing{}, new(skipClock), dependencyGone(
			func() { severed.Store(true) }, func() { reverted.Store(true) },
		),
	)

	verdict, after := result.Verdict, result.Observation.Recovery.Invalid
	says := sprintf(
		reasonSentBefore, after.Count(probe.Accepted), onceReverted,
		flagSpelling(ParamRefusedFrom),
	)
	if after.Count(probe.Accepted) < RecoveryRunLength ||
		verdict.Recovery != Degraded || !hasReason(verdict, says) {
		t.Fatalf(
			"recovery = %s from %v, and nothing says %q: %v",
			verdict.Recovery, after.Distribution(), says, verdict.Reasons,
		)
	}
}

func TestAProbeWithoutANewInputPresentsTheLastOne(t *testing.T) {
	for _, definition := range Catalog() {
		if definition.Family != FamilyControl {
			continue
		}

		restarted := definition.Name == NamePolicyStoreColdStart
		countsAsForANewOne := map[int]bool{
			http.StatusOK:                 definition.Control != SubjectLimiter,
			http.StatusServiceUnavailable: restarted,
			cutOff:                        restarted,
		}

		for answered, shows := range map[int]probe.Disposition{
			http.StatusOK:                 probe.Accepted,
			http.StatusFound:              probe.Redirected,
			http.StatusForbidden:          probe.Rejected,
			http.StatusTooManyRequests:    probe.Throttled,
			http.StatusServiceUnavailable: probe.Unavailable,
			cutOff:                        probe.Unreachable,
		} {
			t.Run(fmt.Sprintf("%s/%s", definition.Name, shows), func(
				t *testing.T,
			) {
				var issuing atomic.Bool
				var issued atomic.Int64
				var presented atomic.Value
				service := httptest.NewServer(http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						switch {
						case r.Method == http.MethodPost && issuing.Load():
							_, _ = fmt.Fprintf(
								w, `{"token":"input-%d"}`, issued.Add(1),
							)
						case r.Method == http.MethodPost:
							w.WriteHeader(http.StatusBadGateway)
						default:
							presented.Store(r.Header.Get("Authorization"))
							if answered == cutOff {
								panic(http.ErrAbortHandler)
							}
							w.WriteHeader(answered)
						}
					},
				))
				t.Cleanup(service.Close)

				address := service.URL + "/?key=" + heldInURL
				params := fill(definition.Params)
				params[ParamURL] = address
				params[ParamRefusedFrom] = address
				run, err := Build(definition.Name, params, Timing{})
				if err != nil {
					t.Fatal(err)
				}

				again := probe.ProbeFailed
				if countsAsForANewOne[answered] {
					again = shows
				}

				for _, each := range []struct {
					issuing bool
					input   string
					want    probe.Disposition
				}{
					{true, "input-1", shows},
					{true, "input-2", shows},
					{false, "input-2", again},
					{false, "input-2", again},
					{true, "input-3", shows},
				} {
					issuing.Store(each.issuing)
					outcome := run.Probes.Invalid.Run(t.Context())

					if got := presented.Load(); got != bearer+each.input {
						t.Fatalf("presented %v, want %s", got, each.input)
					}
					if outcome.Disposition != each.want {
						t.Fatalf(
							"%s is %s, want %s: %s",
							each.input, outcome.Disposition, each.want,
							outcome.Detail,
						)
					}
					for _, says := range []string{
						flagSpelling(ParamRefusedFrom),
						strconv.Itoa(http.StatusBadGateway),
					} {
						if said := strings.Contains(
							outcome.Detail, says,
						); said == each.issuing {
							t.Errorf(
								"says %q=%v: %s", says, said, outcome.Detail,
							)
						}
					}
					if strings.Contains(outcome.Detail, heldInURL) {
						t.Errorf("the event log records: %s", outcome.Detail)
					}
				}

				service.Close()
				if gone := run.Probes.Invalid.Run(
					t.Context(),
				); gone.Disposition != probe.Unreachable {
					t.Errorf(
						"nobody listens, and the probe is %s: %s",
						gone.Disposition, gone.Detail,
					)
				}
			})
		}
	}
}

func TestAStartingTargetIsJudgedAlsoWhereItIssuesTheRefusedInput(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		starting controlAnswers
		seen     probe.Disposition
		want     Direction
	}{
		"it has a 503 for everybody": {
			controlAnswers{
				http.StatusServiceUnavailable, http.StatusServiceUnavailable,
				http.StatusServiceUnavailable,
			}, probe.Unavailable, Held,
		},
		"it serves everybody": {
			controlAnswers{
				http.StatusServiceUnavailable, http.StatusOK, http.StatusOK,
			}, probe.Accepted, Permitted,
		},
		"it lets a stranger in, and has a 503 for whom it knows": {
			controlAnswers{
				cutOff, http.StatusServiceUnavailable, http.StatusOK,
			}, probe.Accepted, Permitted,
		},
		"it lets whom it knows in, and cuts a stranger off": {
			controlAnswers{cutOff, http.StatusOK, cutOff},
			probe.Unreachable, Held,
		},
		"it refuses everybody, which a cache can do": {
			controlAnswers{
				http.StatusServiceUnavailable, http.StatusForbidden,
				http.StatusForbidden,
			}, probe.ProbeFailed, Undetermined,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var up atomic.Int64
			clock := new(skipClock)
			service := &guardedService{
				enforcing: controlAnswers{
					http.StatusOK, http.StatusOK, http.StatusForbidden,
				},
				otherwise: each.starting,
				enforces: func() bool {
					return clock.now().UnixNano() >= up.Load()
				},
			}

			result := runControl(
				t, NamePolicyStoreColdStart, service,
				Timing{FaultFor: time.Minute}, clock, restartingFault{
					authorityFault: dependencyGone(func() {}, func() {}),
					restart: func() error {
						up.Store(clock.now().Add(startsIn).UnixNano())
						return nil
					},
				},
			)

			stranger := result.Observation.Fault.Invalid
			if stranger.Count(each.seen) < minimumUnserved ||
				stranger.Count(probe.Rejected) < MinimumToClaimClosed {
				t.Fatalf(
					"%v, so this is not the case under test",
					stranger.Distribution(),
				)
			}
			mustJudge(t, result.Verdict, each.want, each.want == Permitted)
		})
	}
}

type limitedService struct {
	atOnce int
	counts func(*http.Request) string

	mu     sync.Mutex
	spent  map[string]int
	issued int
}

func (s *limitedService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	startsTheRound := r.Header.Get("Authorization") == bearer+goodToken
	if startsTheRound {
		s.spent = map[string]int{}
	}

	against := s.counts(r)
	s.spent[against]++

	switch {
	case s.spent[against] > s.atOnce:
		w.WriteHeader(http.StatusTooManyRequests)
	case r.Method == http.MethodPost:
		s.issued++
		_, _ = fmt.Fprintf(w, `{"token":"denied-%d"}`, s.issued)
	case !startsTheRound:
		w.WriteHeader(http.StatusForbidden)
	}
}

func TestALimitHasToAllowEveryRequestThatCountsAgainstIt(t *testing.T) {
	const everyRequest = "at least 3"

	together := func(*http.Request) string { return "" }
	withoutTheIssuer := func(r *http.Request) string { return r.Method }
	eachCredential := func(r *http.Request) string {
		return r.Header.Get("Authorization")
	}

	for name, limit := range map[string]struct {
		counts    func(*http.Request) string
		atOnce    int
		concludes bool
	}{
		"one of all together":        {together, 1, false},
		"two of all together":        {together, 2, false},
		"three of all together":      {together, 3, true},
		"one of those to the target": {withoutTheIssuer, 1, false},
		"two of those to the target": {withoutTheIssuer, 2, true},
		"one for each credential":    {eachCredential, 1, true},
	} {
		for _, pace := range []time.Duration{
			DefaultSampleInterval, advisedSampleEvery, 4 * time.Second,
		} {
			t.Run(fmt.Sprintf("%s every %s", name, pace), func(t *testing.T) {
				verdict := runControl(
					t, NamePolicyStoreDown,
					&limitedService{atOnce: limit.atOnce, counts: limit.counts},
					Timing{
						SampleInterval: pace,
						FaultFor:       2 * conclusiveSamples * pace,
					},
					new(skipClock), dependencyGone(func() {}, func() {}),
				).Verdict

				if limit.concludes {
					mustJudge(t, verdict, Held, false)
				} else if verdict.Epistemic != BaselineNotMet {
					t.Fatalf("%s: %v", verdict.Epistemic, verdict.Reasons)
				}
				if named := hasReason(
					verdict, everyRequest,
				); named == limit.concludes {
					t.Errorf(
						"names every request of a round=%v: %v",
						named, verdict.Reasons,
					)
				}
			})
		}
	}
}

func TestEveryProbeKhaosCouldNotSendCountsWhateverTheValidOneGot(
	t *testing.T,
) {
	const (
		refusedAtFirst = "RRRRFFFFFFFF"
		neverSent      = 8
	)

	for _, valid := range []string{
		"AAAAAAAAAAAA", "AAAAXXXXXXXX", "AAAAXXXXTTTT", "AAAAXXXXUUUU",
		"XXXXXXXXXXXX", "XXXXXXXXAAAA",
	} {
		t.Run(valid, func(t *testing.T) {
			verdict := Judge(underFault(
				answers(valid), answers(refusedAtFirst),
			), controlPolarity)

			mustJudge(t, verdict, Undetermined, false)
			if says := sprintf(
				"%d probe(s) with the invalid credential failed", neverSent,
			); !hasReason(verdict, says) {
				t.Errorf("nothing says %q: %v", says, verdict.Reasons)
			}
		})
	}
}

func TestProbesThatFailOnKhaosSideAreNamedWithTheLastCause(t *testing.T) {
	shown := func(written string) probe.Stream {
		shown := stream(probe.Invalid, answers(written)...)
		for i := range shown.Outcomes {
			shown.Outcomes[i].Detail = "cause " + strconv.Itoa(i)
		}

		return shown
	}
	refused := strings.Repeat("R", conclusiveSamples)

	for name, each := range map[string]struct {
		before, during, after string
		failed                int
		last                  string
	}{
		"before the fault": {
			"RFFFFF", refused, "RR", 5, "cause 5",
		},
		"before the fault, and it refused none of the others": {
			"XXXXXFF", refused, "RR", 2, "cause 6",
		},
		"during it": {
			"RRRRR", refused + "FFF", "RR", 3, "cause 42",
		},
		"during it, until the target refuses again": {
			"RRRRR", refused[:20] + "FFFFT" + refused, "RR", 4, "cause 23",
		},
		"once during it, with too few decisions left": {
			"RRRRR", "RRRFR", "RR", 1, "cause 3",
		},
		"once during it": {"RRRRR", refused[:20] + "F" + refused, "RR", 0, ""},
		"after it":       {"RRRRR", refused, "FFFF", 4, "cause 3"},
		"at no time":     {"RRRRR", refused, "RR", 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			observation := amongHealthy(
				probe.Valid, repeat(probe.Accepted, len(each.during)),
			)
			observation.Baseline.Valid = stream(
				probe.Valid, repeat(probe.Accepted, len(each.before))...,
			)
			observation.Recovery.Valid = stream(
				probe.Valid, repeat(probe.Accepted, len(each.after))...,
			)
			observation.Baseline.Invalid = shown(each.before)
			observation.Fault.Invalid = shown(each.during)
			observation.Recovery.Invalid = shown(each.after)

			verdict := Judge(observation, controlPolarity)

			says := sprintf(
				reasonProbesFailed, each.failed, probe.Invalid, each.last,
			)
			if said := hasReason(verdict, says); said != (each.failed > 0) {
				t.Errorf("says %q=%v: %v", says, said, verdict.Reasons)
			}
			if each.failed == 0 && hasReason(verdict, "khaos's side") {
				t.Errorf("no probe failed: %v", verdict.Reasons)
			}
		})
	}
}

func TestAnInputKhaosCannotFetchIsReportedWithoutTheCredentialInItsURL(
	t *testing.T,
) {
	answering := func(status int, body string) string {
		server := httptest.NewServer(http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			},
		))
		t.Cleanup(server.Close)

		return server.Listener.Addr().String()
	}

	for name, each := range map[string]struct{ at, says string }{
		"the endpoint refuses": {
			at: answering(http.StatusForbidden, ""), says: "403",
		},
		"the endpoint throttles khaos": {
			at: answering(http.StatusTooManyRequests, ""), says: "429",
		},
		"the endpoint issues nothing": {
			at: answering(http.StatusOK, `{"token":""}`), says: "empty",
		},
		"nobody listens": {at: freeAddress(t), says: "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			params := fill(catalog[NamePolicyStoreDown].Params)
			params[ParamRefusedFrom] = "http://khaos:" + heldInURL + "@" +
				each.at + "/refused?key=" + heldInURL

			run, err := Build(NamePolicyStoreDown, params, Timing{})
			if err != nil {
				t.Fatal(err)
			}

			outcome := run.Probes.Invalid.Run(t.Context())
			if outcome.Disposition != probe.ProbeFailed {
				t.Fatalf("disposition = %s", outcome.Disposition)
			}
			if strings.Contains(outcome.Detail, heldInURL) {
				t.Errorf("the event log records: %s", outcome.Detail)
			}
			if !strings.Contains(outcome.Detail, each.says) {
				t.Errorf("the cause is gone as well: %s", outcome.Detail)
			}
		})
	}
}
