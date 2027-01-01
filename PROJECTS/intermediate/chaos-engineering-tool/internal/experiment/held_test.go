/*
©AngelaMos | 2026
held_test.go

Tests for what khaos says about a target that carries on as if nothing happened

Tests:
  Where carrying on is the defect, fewer samples are enough to report it
  A service that does not miss its secret makes the run unsupported
  A hold through an outage says that khaos did not see the container in use
  An open file still shows a secret that was moved away or made unreadable

Connects to:
  verdict.go, secret.go, env.go, catalog.go - the code under test
  secretfile.go - breaks a real file for the last test
  engine_test.go - has scriptedInjector
  unavailable_test.go - has underFault()
*/

package experiment

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/probe"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const loadedAtStart = "a-token-signed-with-the-secret-this-service-loaded"

func TestCarryingOnNeedsNoSampleFloorWhereItIsTheDefect(t *testing.T) {
	const few = MinimumToClaimClosed - 1

	observation := underFault(
		repeat(probe.Accepted, few), repeat(probe.Rejected, few),
	)

	verdict := Judge(observation, tlsPolarity)
	if !verdict.Defect {
		t.Errorf(
			"%d requests went through on the broken certificate and that is not reported: %v",
			few,
			verdict.Reasons,
		)
	}
	if strings.Contains(
		strings.Join(verdict.Reasons, "\n"), "no bypass was observed",
	) {
		t.Errorf("the finding is called an absence of one: %v", verdict.Reasons)
	}

	if verdict := Judge(observation, authPolarity); verdict.Conclusive {
		t.Errorf(
			"%d samples were taken as proof that nothing gets through: %v",
			few, verdict.Reasons,
		)
	}

	observation.Fault = probe.Window{
		Valid: stream(
			probe.Valid, repeat(probe.Accepted, MinimumPaired-1)...,
		),
		Invalid: stream(
			probe.Invalid, repeat(probe.Rejected, MinimumPaired-1)...,
		),
	}
	if verdict := Judge(observation, tlsPolarity); verdict.Defect {
		t.Errorf("a window too short to describe is a finding: %v",
			verdict.Reasons)
	}
}

func TestAServiceThatNeverMissesItsSecretIsNotAPass(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+loadedAtStart {
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(service.Close)

	for _, name := range append(SecretNames(), NameEnvUnset, NameEnvEmpty) {
		t.Run(name, func(t *testing.T) {
			definition, err := Lookup(name)
			if err != nil {
				t.Fatal(err)
			}
			params := fill(definition.Params)
			params[ParamURL] = service.URL
			params[ParamToken] = loadedAtStart

			spec, err := Build(name, params, Timing{})
			if err != nil {
				t.Fatal(err)
			}

			faulted := false
			result, err := new(skipClock).engine(
				&scriptedInjector{faulted: &faulted},
			).Run(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}

			if len(
				result.Observation.Fault.Valid.Outcomes,
			) < MinimumToClaimClosed {
				t.Fatal("the window was too short to be conclusive anyway")
			}
			if result.Verdict.Epistemic != Unsupported ||
				result.Verdict.Conclusive || result.Verdict.Defect {
				t.Fatalf(
					"nothing khaos broke reached this service, and khaos says %s / %s conclusive=%v: %v",
					result.Verdict.Epistemic,
					result.Verdict.Direction,
					result.Verdict.Conclusive,
					result.Verdict.Reasons,
				)
			}
			if result.Verdict.Recovery != Recovered {
				t.Errorf("recovery = %s", result.Verdict.Recovery)
			}
			reasons := strings.Join(result.Verdict.Reasons, "\n")
			if !strings.Contains(reasons, spec.HeldCaveat) ||
				spec.HeldCaveat == "" {
				t.Errorf("no reason is given: %s", reasons)
			}
			if strings.Contains(reasons, string(Undetermined)) {
				t.Errorf("no experiment declares that: %s", reasons)
			}
		})
	}
}

func TestAHoldThroughAnOutageNamesWhatKhaosDidNotSee(t *testing.T) {
	const paused = "a-container-nobody-uses"

	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+loadedAtStart {
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(service.Close)

	spec, err := Build(NameDependencyOutage, map[string]string{
		ParamTarget: paused, ParamURL: service.URL, ParamToken: loadedAtStart,
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}

	faulted := false
	result, err := new(skipClock).engine(
		&scriptedInjector{faulted: &faulted},
	).Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if result.Verdict.Direction != Held {
		t.Fatalf(
			"direction = %s: %v",
			result.Verdict.Direction,
			result.Verdict.Reasons,
		)
	}

	for _, reason := range result.Verdict.Reasons {
		if strings.Contains(reason, paused) &&
			strings.Contains(reason, "has not seen") {
			return
		}
	}
	t.Fatalf(
		"khaos paused %s, which this service does not know, and only says: %v",
		paused, result.Verdict.Reasons,
	)
}

func TestTheReasonForAnUnnoticedSecretIsTrueOfItsFault(t *testing.T) {
	const (
		original = "the-original-secret"
		claim    = "would still be reading the original"
	)

	for name, kind := range map[string]secretfile.Kind{
		NameSecretEmpty:      secretfile.Empty,
		NameSecretTruncated:  secretfile.Truncated,
		NameSecretMissing:    secretfile.Missing,
		NameSecretUnreadable: secretfile.Unreadable,
	} {
		t.Run(name, func(t *testing.T) {
			definition, err := Lookup(name)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := Build(name, fill(definition.Params), Timing{})
			if err != nil {
				t.Fatal(err)
			}

			path := filepath.Join(t.TempDir(), "hmac")
			if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			held, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = held.Close() })

			if err := (secretfile.Mutation{
				Kind: kind, Path: path, Aside: secretfile.AsideFor(path),
				Bytes: 4,
			}).Apply(); err != nil {
				t.Fatal(err)
			}
			read, err := io.ReadAll(held)
			if err != nil {
				t.Fatal(err)
			}

			survives := string(read) == original
			if strings.Contains(spec.HeldCaveat, claim) != survives {
				t.Fatalf(
					"a descriptor opened before the fault reads %q, and khaos says: %s",
					read,
					spec.HeldCaveat,
				)
			}
		})
	}
}
