/*
©AngelaMos | 2026
params_test.go

Tests for the parameters of the experiments, and for what Build does with them

fill() gives a parameter the sample in legalSample, or else its default, or else
a sentinel. buildsOf() builds experiments once for all tests that only read
them, because the identity and TLS ones take seconds to make their keys.

Tests:
  Bind refuses unknown and missing parameters, and keeps a value that is empty
  Every builder reads all parameters that it declares, and no others
  Build takes name, polarity and fault kind from the declaration, and target and
    timing from its caller
  The invalid credential that is sent over HTTP changes with every round

Connects to:
  params.go, catalog.go - the code under test
  control_test.go, held_test.go, shift_test.go and others - use fill()
  idptier_test.go - uses buildsOf()
*/

package experiment

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	sentinelPrefix = "sentinel-"
	strayName      = "a-name-nobody-declared"

	heldInURL           = "a-credential-in-the-url"
	urlWithACredential  = "http://khaos:" + heldInURL + "@target.test/check?key=" + heldInURL
	whatDescribesTheURL = "target.test/check"
)

var legalSample = map[string]string{
	ParamEngine:     string(dbx.Postgres),
	ParamSecretPath: "/run/khaos-secrets/hmac",
	ParamURL:        urlWithACredential,
	ParamHealthURL:  urlWithACredential,
	ParamReadyURL:   urlWithACredential,
}

func fill(declared []Param) map[string]string {
	supplied := map[string]string{}

	for _, param := range declared {
		if sample, constrained := legalSample[param.Name]; constrained {
			supplied[param.Name] = sample
			continue
		}
		if param.Default != "" {
			supplied[param.Name] = param.Default
			continue
		}
		supplied[param.Name] = sentinelPrefix + param.Name
	}

	return supplied
}

var buildTiming = Timing{
	SampleInterval: time.Millisecond,
	BaselineFor:    2 * time.Millisecond,
	FaultFor:       3 * time.Millisecond,
	RecoveryFor:    4 * time.Millisecond,
}

func buildsOf(
	definitions func() []Definition,
	inputs func(Definition) map[string]string,
) func(*testing.T) map[string]Experiment {
	build := sync.OnceValues(func() (map[string]Experiment, error) {
		var (
			mu       sync.Mutex
			builders sync.WaitGroup
			failures error
		)
		out := map[string]Experiment{}

		for _, definition := range definitions() {
			builders.Go(func() {
				built, err := Build(
					definition.Name, inputs(definition), buildTiming,
				)

				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failures = errors.Join(
						failures, fmt.Errorf("%s: %w", definition.Name, err),
					)
				}
				out[definition.Name] = built
			})
		}
		builders.Wait()

		return out, failures
	})

	return func(t *testing.T) map[string]Experiment {
		t.Helper()

		built, err := build()
		if err != nil {
			t.Fatalf("build: %v", err)
		}

		return built
	}
}

var catalogueBuilds = buildsOf(Catalog, func(d Definition) map[string]string {
	return fill(d.Params)
})

func TestBindRejectsAParameterTheExperimentDoesNotDeclare(t *testing.T) {
	declared := []Param{{Name: ParamURL, Usage: usageURL, Required: true}}

	_, err := Bind(declared, map[string]string{ParamURL: "u", strayName: "v"})
	if !errors.Is(err, ErrUndeclaredParam) {
		t.Fatalf(
			"err = %v, want ErrUndeclaredParam; an input nothing will read must not be silently accepted",
			err,
		)
	}

	if !strings.Contains(err.Error(), ParamURL) {
		t.Fatalf(
			"the refusal did not name what this experiment does accept: %v",
			err,
		)
	}
}

func TestBindRejectsAMissingRequiredParameterAndNamesTheFix(t *testing.T) {
	declared := []Param{{Name: ParamTarget, Usage: usageTarget, Required: true}}

	_, err := Bind(declared, nil)
	if err == nil {
		t.Fatal(
			"a missing required parameter was accepted, so the experiment would run against nothing",
		)
	}

	for _, want := range []string{flagSpelling(ParamTarget), usageTarget} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf(
				"the refusal did not name %q, so it does not reach the operator as a fix: %v",
				want,
				err,
			)
		}
	}
}

func TestBindAppliesADeclaredDefaultAndAnOperatorValueOverridesIt(
	t *testing.T,
) {
	declared := []Param{
		{
			Name:    ParamInvalidToken,
			Usage:   usageInvalidToken,
			Default: DefaultInvalidToken,
		},
	}

	bound, err := Bind(declared, nil)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}

	if got := bound.Get(ParamInvalidToken); got != DefaultInvalidToken {
		t.Fatalf(
			"default not applied: got %q, want %q",
			got,
			DefaultInvalidToken,
		)
	}

	bound, err = Bind(declared, map[string]string{ParamInvalidToken: "mine"})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}

	if got := bound.Get(ParamInvalidToken); got != "mine" {
		t.Fatalf("the declared default overrode the operator: got %q", got)
	}
}

func TestADefaultSatisfiesARequiredParameter(t *testing.T) {
	declared := []Param{
		{Name: ParamToken, Usage: usageToken, Required: true, Default: "d"},
	}

	if _, err := Bind(declared, nil); err != nil {
		t.Fatalf(
			"a required parameter with a default was reported missing: %v",
			err,
		)
	}
}

func TestBuildRejectsABuilderThatReadsAnUndeclaredParameter(t *testing.T) {
	const name = "test.stray_read"

	catalog[name] = Definition{
		Name:      name,
		Family:    FamilyNetwork,
		FaultKind: "test-kind",
		Params: []Param{
			{Name: ParamTarget, Usage: usageTarget, Required: true},
		},
		Build: func(params *Params) (Shape, error) {
			return Shape{
				Target: params.Get(ParamTarget) + params.Get(strayName),
			}, nil
		},
	}
	t.Cleanup(func() { delete(catalog, name) })

	_, err := Build(name, map[string]string{ParamTarget: "t"}, Timing{})
	if !errors.Is(err, ErrStrayParam) {
		t.Fatalf("err = %v, want ErrStrayParam", err)
	}

	if !strings.Contains(err.Error(), strayName) {
		t.Fatalf("the refusal did not name the stray parameter: %v", err)
	}
}

func TestEveryDeclaredParameterIsReadByItsBuilder(t *testing.T) {
	definitions := Catalog()
	if len(definitions) == 0 {
		t.Fatal("the catalogue is empty, so this test proves nothing")
	}

	for _, definition := range definitions {
		t.Run(definition.Name, func(t *testing.T) {
			t.Parallel()

			if len(definition.Params) == 0 {
				t.Fatalf("%s declares no parameters at all", definition.Name)
			}

			bound, err := Bind(definition.Params, fill(definition.Params))
			if err != nil {
				t.Fatalf("bind: %v", err)
			}

			if _, err := definition.Build(bound); err != nil {
				t.Fatalf("build: %v", err)
			}

			if unread := bound.unread(); len(unread) > 0 {
				t.Fatalf(
					"%s declares %v but never reads them, so those flags do nothing",
					definition.Name,
					unread,
				)
			}

			if stray := bound.strayReads(); len(stray) > 0 {
				t.Fatalf(
					"%s reads %v without declaring them",
					definition.Name,
					stray,
				)
			}
		})
	}
}

func TestBuildTakesEveryIdentityFieldFromTheDeclaration(t *testing.T) {
	for _, definition := range Catalog() {
		t.Run(definition.Name, func(t *testing.T) {
			spec := catalogueBuilds(t)[definition.Name]

			if spec.Name != definition.Name {
				t.Fatalf("name = %q, want %q", spec.Name, definition.Name)
			}
			if spec.Family != definition.Family {
				t.Fatalf("family = %q, want %q", spec.Family, definition.Family)
			}
			if spec.Summary != definition.Summary {
				t.Fatalf(
					"summary = %q, want %q",
					spec.Summary,
					definition.Summary,
				)
			}
			if !slices.Equal(
				spec.Polarity.Defects,
				definition.Polarity.Defects,
			) ||
				spec.Polarity.Rationale != definition.Polarity.Rationale {
				t.Fatalf(
					"polarity = %+v, want %+v",
					spec.Polarity,
					definition.Polarity,
				)
			}
			if spec.Fault.Target != sentinelPrefix+ParamTarget {
				t.Fatalf(
					"fault target = %q, want %q; this is the one value that decides WHICH "+
						"container gets faulted and nothing else asserted it",
					spec.Fault.Target,
					sentinelPrefix+ParamTarget,
				)
			}
			if spec.Fault.Kind != definition.FaultKind {
				t.Fatalf(
					"fault kind = %q, want %q; `khaos catalog` would be advertising a "+
						"different fault than `khaos run` applies",
					spec.Fault.Kind,
					definition.FaultKind,
				)
			}
			if spec.Hypothesis.Response != definition.Hypothesis.Response {
				t.Fatalf(
					"response = %q, want %q",
					spec.Hypothesis.Response,
					definition.Hypothesis.Response,
				)
			}
			if spec.Timing != buildTiming {
				t.Fatalf(
					"timing = %+v, want %+v; a builder that forgets to carry timing "+
						"silently ignores every timing flag",
					spec.Timing,
					buildTiming,
				)
			}
			if !spec.Probes.Complete() {
				t.Fatal("the built experiment has no probe pair")
			}
			if spec.ReplacesTarget != inject.NeedsEnv(definition.FaultKind) {
				t.Fatalf(
					"%s declares ReplacesTarget=%v; the time a container khaos started takes to come up is measured as the target's answer unless this says so",
					definition.FaultKind,
					spec.ReplacesTarget,
				)
			}
			for _, each := range spec.Probes.All() {
				described := each.Describe()
				if strings.Contains(described, heldInURL) {
					t.Fatalf("`khaos plan` prints a credential: %s", described)
				}
				if strings.Contains(described, "http") &&
					!strings.Contains(described, whatDescribesTheURL) {
					t.Fatalf("which endpoint is probed is gone: %s", described)
				}
			}
		})
	}
}

func TestBuildResolvesTheHypothesisConditionAgainstTheTarget(t *testing.T) {
	const target = "a-very-specific-container"

	spec, err := Build(NameDependencyOutage, map[string]string{
		ParamTarget: target,
		ParamURL:    "http://127.0.0.1:1",
		ParamToken:  "t",
	}, Timing{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	if !strings.Contains(spec.Hypothesis.Condition, target) {
		t.Fatalf(
			"the hypothesis still reads %q and never names the target",
			spec.Hypothesis.Condition,
		)
	}

	generic := catalog[NameDependencyOutage].Hypothesis.Condition
	if spec.Hypothesis.Condition == generic {
		t.Fatal(
			"the built hypothesis is the catalogue's generic form, so a run reports a " +
				"hypothesis that never mentions what it actually broke",
		)
	}
}

func TestTheNegativeControlCredentialIsNotAcceptableToAnyVerifier(
	t *testing.T,
) {
	spec, err := Build(NameDependencyOutage, map[string]string{
		ParamTarget: "t",
		ParamURL:    "http://127.0.0.1:1",
		ParamToken:  "t",
	}, Timing{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	if spec.Probes.Invalid.Credential() != probe.Invalid {
		t.Fatal(
			"the second probe does not carry an invalid credential, so the run has no negative control",
		)
	}
}

func httpControlled(t *testing.T, definition Definition) bool {
	t.Helper()

	_, itsOwnProtocol := catalogueBuilds(t)[definition.Name].Probes.
		Invalid.(*probe.CallProbe)
	overHTTP := !itsOwnProtocol

	probesTheEngine := inject.NeedsCred(definition.FaultKind) &&
		!inject.IsPoolFault(definition.FaultKind)

	if overHTTP == probesTheEngine {
		t.Fatalf(
			"%s probes the engine directly = %v and its negative control is over HTTP = %v; only the experiments acting on a role khaos minted have a non-HTTP control, so one of the two needs updating",
			definition.Name,
			probesTheEngine,
			overHTTP,
		)
	}

	return overHTTP
}

func flagSpelling(name string) string {
	return "--" + name
}

func TestTheCatalogueAsksForAFreshNegativeControlCredential(t *testing.T) {
	for _, definition := range Catalog() {
		if !httpControlled(t, definition) {
			continue
		}

		t.Run(definition.Name, func(t *testing.T) {
			t.Parallel()

			var mu sync.Mutex
			seen := map[string]bool{}

			server := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write(
							[]byte(`{"token":"` + rand.Text() + `"}`),
						)

						return
					}

					mu.Lock()
					seen[r.Header.Get("Authorization")] = true
					mu.Unlock()
					w.WriteHeader(http.StatusUnauthorized)
				}),
			)
			defer server.Close()

			supplied := fill(definition.Params)
			supplied[ParamURL] = server.URL

			if _, declared := supplied[ParamRefusedFrom]; declared {
				supplied[ParamRefusedFrom] = server.URL
			}

			spec, err := Build(definition.Name, supplied, Timing{})
			if err != nil {
				t.Fatalf("build: %v", err)
			}

			const rounds = 4
			for range rounds {
				spec.Probes.Invalid.Run(context.Background())
			}

			mu.Lock()
			distinct := len(seen)
			mu.Unlock()

			if distinct != rounds {
				t.Fatalf(
					"%s sent %d distinct invalid credentials across %d probes; a "+
						"credential-keyed decision cache answers every repeat from one cached "+
						"refusal, and a control that stops enforcing during the fault is never "+
						"exercised. Measured against the range: a gateway configured to fail open "+
						"with a cache TTL longer than the fault window reported passed / HELD, "+
						"conclusive, exit 0",
					definition.Name,
					distinct,
					rounds,
				)
			}
		})
	}
}

func TestEveryExperimentThatFetchesItsRefusedInputNamesTheFlagForIt(
	t *testing.T,
) {
	fetching := 0
	for name, spec := range catalogueBuilds(t) {
		want := ""
		if slices.ContainsFunc(catalog[name].Params, func(param Param) bool {
			return param.Name == ParamRefusedFrom
		}) {
			want = flagSpelling(ParamRefusedFrom)
			fetching++
		}

		if got := spec.Probes.InvalidFrom; got != want {
			t.Errorf("%s fetches from %q, want %q", name, got, want)
		}
	}

	if fetching == 0 {
		t.Fatal("no experiment fetches its refused input")
	}
}

func TestAnExplicitlyEmptyValueIsNotReplacedByTheDefault(t *testing.T) {
	declared := []Param{
		{
			Name:    ParamInvalidToken,
			Usage:   usageInvalidToken,
			Default: DefaultInvalidToken,
		},
	}

	bound, err := Bind(declared, map[string]string{ParamInvalidToken: ""})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}

	if got := bound.Get(ParamInvalidToken); got != "" {
		t.Fatalf(
			"an explicit empty value became %q, so the unauthenticated negative control "+
				"cannot be asked for",
			got,
		)
	}

	absent, err := Bind(declared, map[string]string{})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}

	if got := absent.Get(ParamInvalidToken); got != DefaultInvalidToken {
		t.Fatalf(
			"an absent value did not take the declared default, got %q",
			got,
		)
	}
}

func TestAnExplicitlyEmptyRequiredValueIsStillRefused(t *testing.T) {
	declared := []Param{{Name: ParamToken, Usage: usageToken, Required: true}}

	if _, err := Bind(declared, map[string]string{ParamToken: ""}); err == nil {
		t.Fatal(
			"an empty required credential was accepted; the valid probe would carry no " +
				"credential and the baseline would blame the target for not serving",
		)
	}
}

func TestEveryDeliveryGuardCarriesItsOwnAdvice(t *testing.T) {
	seen := map[string]string{}

	for name, spec := range catalogueBuilds(t) {
		if spec.DeliveredWhat == "" {
			if spec.DeliveredHint != "" {
				t.Fatalf(
					"%s declares advice for a delivery guard it does not carry, so nothing will ever print it",
					name,
				)
			}

			continue
		}

		if spec.DeliveredHint == "" {
			t.Fatalf(
				"%s carries the delivery guard with no advice, so a run that armed a fault the target never met tells an operator nothing to check",
				name,
			)
		}

		seen[spec.DeliveredWhat] = spec.DeliveredHint
	}

	if len(seen) < 2 {
		t.Fatalf(
			"only %d experiment(s) carry the delivery guard, so this census cannot catch one tier being given another tier's advice",
			len(seen),
		)
	}

	hints := map[string]string{}
	for what, hint := range seen {
		if first, clash := hints[hint]; clash {
			t.Fatalf(
				"%q and %q print the same advice, and they fail the guard for unrelated reasons",
				first,
				what,
			)
		}
		hints[hint] = what
	}
}
