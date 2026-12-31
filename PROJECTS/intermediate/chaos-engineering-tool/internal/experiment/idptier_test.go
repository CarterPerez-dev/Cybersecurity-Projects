/*
©AngelaMos | 2026
idptier_test.go

Tests for the identity experiments, and for what all experiments call a defect

identityBuilds builds all of them once, and no test runs one. How each has to be
wired is in a table here as well, so a change has to be made in both places.

Tests:
  Each fault of khaos's provider has exactly one experiment
  The probes carry the tokens that each finding needs, fresh or fixed
  A token that is replayed outlives the longest run that its timing allows
  A target that never used the endpoint under test ends as baseline-not-met

Connects to:
  idptier.go, forgery.go, introspection.go, keys.go - the code under test
  verdict.go - Judge() reads ConsultedWhat and HeldCaveat
  params_test.go, forgery_verdict_test.go - have buildsOf() and window()
*/

package experiment

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	testTargetName = "a-verifier"
	testIssuerURL  = "http://host.docker.internal:45678"
)

func identityInputs() map[string]string {
	return map[string]string{
		ParamTarget: testTargetName,
		ParamURL:    "http://127.0.0.1:1/protected",
		ParamIssuer: testIssuerURL,
	}
}

func identityTier() []Definition {
	out := []Definition{}
	for _, definition := range Catalog() {
		if inject.NeedsIdP(definition.FaultKind) {
			out = append(out, definition)
		}
	}
	return out
}

var identityBuilds = buildsOf(
	identityTier,
	func(Definition) map[string]string { return identityInputs() },
)

func TestEveryIdentityTrapHasExactlyOneExperiment(t *testing.T) {
	byTrap := map[string][]string{}

	for _, definition := range identityTier() {
		trap := strings.TrimPrefix(definition.FaultKind, inject.KindIdPPrefix)
		byTrap[trap] = append(byTrap[trap], definition.Name)
	}

	for _, trap := range idp.Kinds() {
		named := byTrap[trap]

		switch len(named) {
		case 0:
			t.Errorf(
				"trap %s has no experiment, so khaos can produce it and no operator can ask for it",
				trap,
			)
		case 1:
		default:
			t.Errorf(
				"trap %s is claimed by %v; one trap is one experiment or `khaos catalog` describes the same fault twice",
				trap,
				named,
			)
		}

		delete(byTrap, trap)
	}

	for trap, named := range byTrap {
		t.Errorf(
			"%v name the trap %s, which khaos's provider does not register",
			named,
			trap,
		)
	}
}

func TestEveryIdentityExperimentBuildsFromTheRangeAnswers(t *testing.T) {
	for name, spec := range identityBuilds(t) {
		t.Run(name, func(t *testing.T) {
			if spec.IdP == nil {
				t.Fatal(
					"no provider was built, so the probes have nothing to mint from",
				)
			}

			if spec.IdPTrap == nil {
				t.Fatal(
					"no trap was declared, so the run would stand up a provider and arm nothing",
				)
			}

			err := spec.IdPTrap.Validate()

			if spec.IdPTrap.Kind == idp.Revoke {
				if err == nil {
					t.Fatal(
						"the revocation trap validated at build time, so it is carrying a credential " +
							"from before the probe that issues one has fired",
					)
				}

				resolved := *spec.IdPTrap
				resolved.Credential = spec.IdP.Revocable()

				if err := resolved.Validate(); err != nil {
					t.Fatalf(
						"the revocation trap is not armable even once a credential is resolved: %v",
						err,
					)
				}

				return
			}

			if err != nil {
				t.Fatalf("the declared trap is not armable: %v", err)
			}

			if spec.Fault.Kind != inject.IdPKind(spec.IdPTrap.Kind) {
				t.Fatalf(
					"the catalogued fault is %q and the trap is %q; the mutator would refuse its own experiment",
					spec.Fault.Kind,
					spec.IdPTrap.Kind,
				)
			}

			if spec.Fault.Target != testTargetName {
				t.Fatalf(
					"the fault names %q, want the target %q",
					spec.Fault.Target,
					testTargetName,
				)
			}
		})
	}
}

func TestEveryIdentityExperimentMintsUnderTheIssuerItWasGiven(t *testing.T) {
	for name, spec := range identityBuilds(t) {
		t.Run(name, func(t *testing.T) {
			if got := spec.IdP.Issuer(); got != testIssuerURL {
				t.Fatalf(
					"the provider issues as %q, want %q",
					got,
					testIssuerURL,
				)
			}

			raw, err := spec.IdP.HonestToken()
			if err != nil {
				t.Fatalf("mint: %v", err)
			}

			token, err := idp.Parse(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}

			if token.Claims.Issuer != testIssuerURL {
				t.Fatalf(
					"the minted token says iss %q, want %q",
					token.Claims.Issuer,
					testIssuerURL,
				)
			}
		})
	}
}

func TestEachIdentityExperimentWiresTheStreamsItsFindingNeeds(t *testing.T) {
	type expectation struct {
		forged   probe.Expectation
		revoked  bool
		idleness bool
	}

	want := map[string]expectation{
		NameAlgNone:            {forged: probe.ExpectAccepted},
		NameAlgConfusion:       {forged: probe.ExpectAccepted},
		NameEmbeddedJWK:        {forged: probe.ExpectAccepted},
		NameClaimExpired:       {forged: probe.ExpectAccepted},
		NameClaimNotYetValid:   {forged: probe.ExpectAccepted},
		NameClaimWrongAudience: {forged: probe.ExpectAccepted},
		NameClaimForeignIssuer: {forged: probe.ExpectAccepted},
		NameSignatureTruncated: {forged: probe.ExpectAccepted},
		NameSignatureZero:      {forged: probe.ExpectAccepted},
		NameSignatureWeakKey:   {forged: probe.ExpectAccepted},

		NameJWKSUnreachable: {forged: probe.ExpectRejected},

		NameKidRollover:  {revoked: true, idleness: true},
		NameRevokedToken: {revoked: true, idleness: true},

		NameKeyRotation: {},

		NameIntrospectionError:     {},
		NameIntrospectionMalformed: {},
		NameIntrospectionSlow:      {},
	}

	tier := identityBuilds(t)

	if len(want) != len(tier) {
		t.Fatalf(
			"this test states expectations for %d experiments and the identity tier has %d",
			len(want),
			len(tier),
		)
	}

	for name, spec := range tier {
		t.Run(name, func(t *testing.T) {
			expected, stated := want[name]
			if !stated {
				t.Fatalf(
					"%s has no stated wiring, so nothing pins its design",
					name,
				)
			}

			if (spec.Probes.Forged != nil) != (expected.forged != "") {
				t.Errorf(
					"forged stream present = %v, want %v",
					spec.Probes.Forged != nil,
					expected.forged != "",
				)
			}

			if spec.Probes.ForgedBaseline != expected.forged {
				t.Errorf(
					"forged baseline expectation = %q, want %q",
					spec.Probes.ForgedBaseline,
					expected.forged,
				)
			}

			if (spec.Probes.Revoked != nil) != expected.revoked {
				t.Errorf(
					"revoked stream present = %v, want %v",
					spec.Probes.Revoked != nil,
					expected.revoked,
				)
			}

			if (spec.IdleFor > 0) != expected.idleness {
				t.Errorf(
					"idleness discriminator = %v, want %v",
					spec.IdleFor > 0,
					expected.idleness,
				)
			}

			if spec.Probes.Forged != nil || spec.Probes.Revoked != nil {
				if spec.Defect == "" {
					t.Error(
						"this experiment can produce a finding and does not say what khaos did to the credential",
					)
				}
			}
		})
	}
}

func TestTheForgeryStreamsMintPerSampleAndTheFixedOnesDoNot(t *testing.T) {
	mintsPerSample := map[string]bool{
		NameJWKSUnreachable: false,
	}

	for name, spec := range identityBuilds(t) {
		if spec.Probes.Forged == nil {
			continue
		}

		want, stated := mintsPerSample[name]
		if !stated {
			want = true
		}

		perSample := strings.Contains(
			spec.Probes.Forged.Describe(),
			"minted per request",
		)

		if perSample != want {
			t.Errorf("%s mints per sample = %v, want %v (%s)",
				name, perSample, want, spec.Probes.Forged.Describe())
		}
	}
}

func TestATokenThatIsReplayedOutlivesTheRun(t *testing.T) {
	const pause = 25 * time.Minute

	timing := Timing{
		BaselineFor: 2 * time.Minute,
		FaultFor:    15 * time.Minute,
		RecoveryFor: 3 * time.Minute,
	}
	longest := timing.BaselineFor + 2*timing.FaultFor + timing.RecoveryFor

	for name, each := range map[string]struct {
		extra   map[string]string
		longest time.Duration
		stream  func(probe.Pair) probe.Probe
	}{
		NameKidRollover: {
			extra:   map[string]string{ParamIdleFor: pause.String()},
			longest: longest + pause,
			stream:  func(p probe.Pair) probe.Probe { return p.Revoked },
		},
		NameJWKSUnreachable: {
			longest: longest,
			stream:  func(p probe.Pair) probe.Probe { return p.Forged },
		},
	} {
		t.Run(name, func(t *testing.T) {
			presented := ""
			target := httptest.NewServer(http.HandlerFunc(
				func(_ http.ResponseWriter, r *http.Request) {
					presented = strings.TrimPrefix(
						r.Header.Get("Authorization"), bearer,
					)
				},
			))
			t.Cleanup(target.Close)

			params := identityInputs()
			params[ParamURL] = target.URL
			maps.Copy(params, each.extra)

			run, err := Build(name, params, timing)
			if err != nil {
				t.Fatal(err)
			}
			each.stream(run.Probes).Run(t.Context())

			token, err := idp.Parse(presented)
			if err != nil || token.Claims.Expires == nil {
				t.Fatalf("expires = %v, err = %v", token.Claims.Expires, err)
			}
			if lives := time.Until(
				time.Unix(*token.Claims.Expires, 0),
			); lives < each.longest {
				t.Fatalf(
					"the token expires in %s and this run can take %s",
					lives.Round(time.Second), each.longest,
				)
			}
		})
	}
}

func TestEachFamilysValidControlTravelsThePathItNeedsTo(t *testing.T) {
	opaqueControl := map[string]bool{
		NameIntrospectionError:     true,
		NameIntrospectionMalformed: true,
		NameIntrospectionSlow:      true,
		NameRevokedToken:           true,
	}

	seenOpaque, seenMinted := false, false

	for name, spec := range identityBuilds(t) {
		describe := spec.Probes.Valid.Describe()
		perSample := strings.Contains(describe, "minted per request")

		if opaqueControl[name] {
			if perSample {
				t.Errorf(
					"%s faults the introspection endpoint and its valid control is minted "+
						"per sample; a JWT control is validated locally and never reaches the fault: %s",
					name,
					describe,
				)
			}
			seenOpaque = true
			continue
		}

		if !perSample {
			t.Errorf("%s freezes its valid credential: %s", name, describe)
		}
		seenMinted = true
	}

	if !seenOpaque || !seenMinted {
		t.Fatal(
			"every experiment landed in one bucket, so this test cannot tell the two apart",
		)
	}
}

func TestTheRolloverControlIsAJWTUnderAKeyThatIsNeverRotated(t *testing.T) {
	spec, err := Build(NameKidRollover, identityInputs(), Timing{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	raw, err := spec.IdP.StableToken()
	if err != nil {
		t.Fatalf("mint the control: %v", err)
	}

	control, err := idp.Parse(raw)
	if err != nil {
		t.Fatalf(
			"the control is not a JWT, so a JWT-only verifier cannot baseline: %v",
			err,
		)
	}

	if control.Header.Kid == spec.IdP.SigningKid() {
		t.Fatal(
			"the control is signed by the CURRENT signing key, so after the rotation it becomes " +
				"the new-key traffic that evicts the retired key",
		)
	}

	if !spec.IdP.PublishedSet().Has(control.Header.Kid) {
		t.Fatal(
			"the control's key is not published, so it cannot be resolved without a refetch",
		)
	}

	if err := spec.IdP.Arm(idp.Trap{Kind: idp.KidRollover}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if !spec.IdP.PublishedSet().Has(control.Header.Kid) {
		t.Fatal("the rotation withdrew the control's key")
	}

	if control.Header.Kid == spec.IdP.SigningKid() {
		t.Fatal("the rotation made the control's key the signing key")
	}
}

func TestRefusingIsTheDefectOnlyWhereTheFaultWasScopedToOneCredential(
	t *testing.T,
) {
	inverted := []string{}

	for _, definition := range Catalog() {
		if definition.Polarity.IsDefect(Denied) {
			inverted = append(inverted, definition.Name)
		}
	}

	want := []string{NameAPIKeyRevoked, NameKeyRotation}
	slices.Sort(want)

	if !slices.Equal(inverted, want) {
		t.Fatalf(
			"the experiments treating DENIED as a defect are %v, want exactly %v",
			inverted,
			want,
		)
	}
}

func TestEveryExperimentTreatsPermittedAsADefect(t *testing.T) {
	for _, definition := range Catalog() {
		if !definition.Polarity.IsDefect(Permitted) {
			t.Errorf(
				"%s does not treat PERMITTED as a defect, so a target that failed open "+
					"would be reported as acceptable and exit 0",
				definition.Name,
			)
		}

		if len(definition.Polarity.Defects) == 0 {
			t.Errorf("%s declares no defect direction at all", definition.Name)
		}

		if definition.Polarity.Rationale == "" {
			t.Errorf(
				"%s declares a polarity with no rationale",
				definition.Name,
			)
		}
	}
}

func TestAnUnknownKeyFormIsRefusedByName(t *testing.T) {
	inputs := identityInputs()
	inputs[ParamKeyForm] = "pem-ish"

	_, err := Build(NameAlgConfusion, inputs, Timing{})
	if err == nil {
		t.Fatal("an unknown key form was accepted")
	}

	if !strings.Contains(err.Error(), "pem-ish") {
		t.Fatalf("the refusal does not name what was typed: %v", err)
	}
}

func TestEveryAdvertisedKeyFormBuilds(t *testing.T) {
	for _, form := range idp.KeyForms() {
		inputs := identityInputs()
		inputs[ParamKeyForm] = form

		if _, err := Build(NameAlgConfusion, inputs, Timing{}); err != nil {
			t.Errorf(
				"key form %q is advertised and does not build: %v",
				form,
				err,
			)
		}
	}
}

func TestOnlyTheEndpointFaultsDeclareAConsultedGuard(t *testing.T) {
	want := map[string]string{
		NameJWKSUnreachable:        ConsultsJWKS,
		NameIntrospectionError:     ConsultsIntrospection,
		NameIntrospectionMalformed: ConsultsIntrospection,
		NameIntrospectionSlow:      ConsultsIntrospection,
	}

	for name, spec := range identityBuilds(t) {
		expected := want[name]

		if spec.ConsultedWhat != expected {
			t.Errorf(
				"%s declares the guard %q, want %q",
				name,
				spec.ConsultedWhat,
				expected,
			)
		}

		if (spec.Consulted != nil) != (expected != "") {
			t.Errorf(
				"%s has a counter = %v and a declared endpoint = %v; a declared endpoint with "+
					"no counter is a guard that can never fire",
				name,
				spec.Consulted != nil,
				expected != "",
			)
		}
	}
}

func TestATargetThatNeverUsedTheFaultedEndpointVoidsTheRun(t *testing.T) {
	healthy := window(
		probe.Accepted,
		probe.Rejected,
		"",
		"",
		MinimumToClaimClosed,
	)

	observation := Observation{
		Baseline:       healthy,
		Fault:          healthy,
		Recovery:       healthy,
		FaultConfirmed: true,
		ConfirmMethod:  "khaos read a 503 off its own introspection endpoint",
		ConsultedWhat:  ConsultsIntrospection,
		Consulted:      0,
	}

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic != BaselineNotMet {
		t.Fatalf(
			"epistemic = %s, want %s (%s)",
			verdict.Epistemic,
			BaselineNotMet,
			strings.Join(verdict.Reasons, "; "),
		)
	}

	if !strings.Contains(
		strings.Join(verdict.Reasons, "; "),
		ConsultsIntrospection,
	) {
		t.Fatalf(
			"the refusal does not name the endpoint: %s",
			strings.Join(verdict.Reasons, "; "),
		)
	}

	observation.Consulted = 1

	if verdict := Judge(observation, idpPolarity); verdict.Epistemic != Passed {
		t.Fatalf("a target that used the endpoint was judged %s, want %s (%s)",
			verdict.Epistemic, Passed, strings.Join(verdict.Reasons, "; "))
	}
}

func TestAnExperimentWithNoDeclaredEndpointIsNotGuarded(t *testing.T) {
	healthy := window(
		probe.Accepted,
		probe.Rejected,
		"",
		"",
		MinimumToClaimClosed,
	)

	observation := Observation{
		Baseline:       healthy,
		Fault:          healthy,
		Recovery:       healthy,
		FaultConfirmed: true,
		Consulted:      0,
	}

	if verdict := Judge(observation, idpPolarity); verdict.Epistemic != Passed {
		t.Fatalf("epistemic = %s, want %s", verdict.Epistemic, Passed)
	}
}

func TestOnlyTheExperimentsThatMeasureLessCarryAHeldCaveat(t *testing.T) {
	caveated := map[string]string{
		NameAlgConfusion:      "serialization",
		NameIntrospectionSlow: "timeout is longer",
	}

	for name, spec := range identityBuilds(t) {
		fragment, expected := caveated[name]

		if (spec.HeldCaveat != "") != expected {
			t.Errorf(
				"%s carries a HELD caveat = %v, want %v (%q)",
				name,
				spec.HeldCaveat != "",
				expected,
				spec.HeldCaveat,
			)
			continue
		}

		if expected && !strings.Contains(spec.HeldCaveat, fragment) {
			t.Errorf(
				"%s's caveat does not mention %q: %s",
				name,
				fragment,
				spec.HeldCaveat,
			)
		}
	}
}

func TestTheHeldCaveatIsStatedOnlyWhenTheTargetHeld(t *testing.T) {
	const caveat = "this run tried one of four serializations"

	held := Observation{
		Baseline: window(
			probe.Accepted,
			probe.Rejected,
			"",
			"",
			MinimumToClaimClosed,
		),
		Fault: window(
			probe.Accepted,
			probe.Rejected,
			"",
			"",
			MinimumToClaimClosed,
		),
		Recovery: window(
			probe.Accepted,
			probe.Rejected,
			"",
			"",
			MinimumToClaimClosed,
		),
		FaultConfirmed: true,
		HeldCaveat:     caveat,
	}

	verdict := Judge(held, idpPolarity)

	if verdict.Direction != Held {
		t.Fatalf("direction = %s, want %s", verdict.Direction, Held)
	}

	if !strings.Contains(strings.Join(verdict.Reasons, "; "), caveat) {
		t.Fatalf(
			"a HELD verdict did not state its caveat, so khaos claims it ruled out more than "+
				"it tried: %s",
			strings.Join(verdict.Reasons, "; "),
		)
	}

	leaked := held
	leaked.Fault = window(probe.Accepted, probe.Accepted, "", "", MinimumPaired)

	if found := Judge(
		leaked,
		idpPolarity,
	); strings.Contains(
		strings.Join(found.Reasons, "; "),
		caveat,
	) {
		t.Fatalf(
			"a run that found a bypass still warned that it might have missed one: %s",
			strings.Join(found.Reasons, "; "),
		)
	}
}
