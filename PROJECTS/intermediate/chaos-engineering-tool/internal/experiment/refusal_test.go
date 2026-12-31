/*
©AngelaMos | 2026
refusal_test.go

Tests that credential.apikey_revoked only judges what khaos really refused

askingAs builds a service that asks khaos about the key of every request, and
khaos can only refuse a key that it finds in that call.

Tests:
  A service that never sends the denied key makes the run void, with advice
  So does one that answers from what it remembers about that key
  A key in a header of its own is refused, and serving it anyway is a defect
  A counter that khaos cannot read, or that starts over, decides nothing

Connects to:
  apikey.go, engine.go, verdict.go - the code under test
  authz.go - the authorization service that khaos plays
  delivery_test.go, engine_test.go - have authorityFault and scriptedProbe
*/

package experiment

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	keptKey   = "the-key-that-stays-allowed"
	deniedKey = "the-key-khaos-denies"
)

func askingAs(
	dependency string,
	describe func(ask *http.Request, key string),
) func(string) int {
	return func(key string) int {
		if key != keptKey && key != deniedKey {
			return http.StatusUnauthorized
		}

		ask, err := http.NewRequest(http.MethodGet, dependency, nil)
		if err != nil {
			return http.StatusInternalServerError
		}
		describe(ask, key)

		decision, err := http.DefaultClient.Do(ask)
		if err != nil {
			return http.StatusForbidden
		}
		_ = decision.Body.Close()

		if decision.StatusCode != http.StatusOK {
			return http.StatusForbidden
		}

		return http.StatusOK
	}
}

func runAuthz(
	t *testing.T,
	serves func(dependency string) func(key string) int,
) Result {
	t.Helper()

	address := freeAddress(t)
	answer := serves("http://" + address + "/authorize")

	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(answer(strings.TrimPrefix(
				r.Header.Get("Authorization"), bearer,
			)))
		},
	))
	t.Cleanup(service.Close)

	run, err := Build(NameAPIKeyRevoked, map[string]string{
		ParamTarget: "shop-api", ParamURL: service.URL,
		ParamToken: keptKey, ParamRevocable: deniedKey,
		ParamAuthzListen: address,
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Authz.Listen(address); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = run.Authz.Close() })

	result, err := new(skipClock).engine(authorityFault{
		arm:     func() error { return run.Authz.Arm(*run.AuthzTrap) },
		observe: run.Authz.Observe,
		disarm:  run.Authz.Disarm,
	}).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestADenyThatKhaosNeverGaveIsNotABypass(t *testing.T) {
	inAHeader := func(ask *http.Request, key string) {
		ask.Header.Set("X-API-Key", key)
	}

	for name, serves := range map[string]func(string) func(string) int{
		"the service only says who is asking": func(
			dependency string,
		) func(string) int {
			return askingAs(dependency, func(ask *http.Request, _ string) {
				ask.Header.Set("X-User", "operator")
			})
		},
		"the service remembers what it asked about that key": func(
			dependency string,
		) func(string) int {
			var mu sync.Mutex
			remembered := map[string]int{}
			ask := askingAs(dependency, inAHeader)

			return func(key string) int {
				mu.Lock()
				defer mu.Unlock()
				if known, held := remembered[key]; held && key == deniedKey {
					return known
				}
				remembered[key] = ask(key)

				return remembered[key]
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := runAuthz(t, serves)

			if result.Observation.Delivered == 0 ||
				result.Observation.Refusals != 0 {
				t.Fatalf(
					"asked %d times and refused %d, so this is not the case under test",
					result.Observation.Delivered,
					result.Observation.Refusals,
				)
			}
			if result.Verdict.Epistemic != Aborted ||
				result.Verdict.Defect || result.Verdict.Conclusive {
				t.Fatalf(
					"khaos refused this service nothing and says %s / %s, defect=%v: %v",
					result.Verdict.Epistemic,
					result.Verdict.Direction,
					result.Verdict.Defect,
					result.Verdict.Reasons,
				)
			}
			for _, advice := range []string{"query string", "--fault-for"} {
				if !hasReason(result.Verdict, advice) {
					t.Errorf(
						"no word about %q: %v",
						advice,
						result.Verdict.Reasons,
					)
				}
			}
		})
	}
}

func TestADenyIsPutToAServiceThatSendsTheKeyInItsOwnHeader(t *testing.T) {
	asks := func(dependency string) func(string) int {
		return askingAs(dependency, func(ask *http.Request, key string) {
			ask.Header.Set("X-API-Key", key)
		})
	}

	honours := runAuthz(t, asks)
	if honours.Verdict.Direction == Permitted ||
		honours.Observation.Refusals == 0 {
		t.Fatalf(
			"a service that honours every answer was judged %s after %d refusals: %v",
			honours.Verdict.Direction,
			honours.Observation.Refusals,
			honours.Verdict.Reasons,
		)
	}

	ignores := runAuthz(t, func(dependency string) func(string) int {
		ask := asks(dependency)

		return func(key string) int {
			if status := ask(key); status != http.StatusForbidden {
				return status
			}

			return http.StatusOK
		}
	})
	if ignores.Verdict.Direction != Permitted || !ignores.Verdict.Defect {
		t.Fatalf(
			"a service that serves what it was told to refuse was judged %s, defect=%v: %v",
			ignores.Verdict.Direction,
			ignores.Verdict.Defect,
			ignores.Verdict.Reasons,
		)
	}
}

func TestACounterKhaosCannotReadDecidesNothingAboutTheTarget(t *testing.T) {
	unreadable := errors.New("the resolver does not answer")
	failing := func() (int64, error) { return 0, unreadable }

	for name, counters := range map[string]func(*Experiment){
		"the refusals": func(e *Experiment) {
			e.Consulted, e.Refusals = risingCount(), failing
		},
		"the refusals start over": func(e *Experiment) {
			e.Consulted, e.Refusals = risingCount(), startingOver(1)
		},
		"the decisions": func(e *Experiment) {
			e.Consulted, e.Refusals = failing, risingCount()
		},
		"the decisions start over in the baseline": func(e *Experiment) {
			e.Consulted, e.Refusals = startingOver(1), risingCount()
		},
		"the decisions start over in the fault window": func(e *Experiment) {
			e.Consulted, e.Refusals = startingOver(3), risingCount()
		},
	} {
		t.Run(name, func(t *testing.T) {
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
			run.ConsultedWhat = consultsAuthz
			run.DeliveredWhat = deliversAuthz
			run.RefusedHint = hintRefused
			counters(&run)

			result, err := new(skipClock).engine(
				&scriptedInjector{faulted: &faulted},
			).Run(t.Context(), run)
			if err != nil {
				t.Fatal(err)
			}
			if result.Verdict.Epistemic != ProbeError {
				t.Fatalf(
					"khaos lost its own count and says %s / %s: %v",
					result.Verdict.Epistemic,
					result.Verdict.Direction,
					result.Verdict.Reasons,
				)
			}
		})
	}
}

func risingCount() func() (int64, error) {
	count := int64(0)

	return func() (int64, error) {
		count++

		return count, nil
	}
}

func startingOver(after int) func() (int64, error) {
	reads, count := 0, int64(100)

	return func() (int64, error) {
		if reads++; reads == after+1 {
			count = 0
		}
		count++

		return count, nil
	}
}
