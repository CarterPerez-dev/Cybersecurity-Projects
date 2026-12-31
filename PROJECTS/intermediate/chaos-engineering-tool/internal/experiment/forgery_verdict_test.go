/*
©AngelaMos | 2026
forgery_verdict_test.go

Tests for how the verdict reads a forged credential, and for the recovery

No target runs here. window and forgeryObservation make up what a run would have
measured, with the same answer in every round.

Tests:
  One accepted forgery is a conclusive defect, and refusing all is a pass
  A target that never trusted the provider, or never checked, is not judged
  Without decisions about the forged credential nothing is called a hold
  A recovery that khaos could not observe is not called healthy

Connects to:
  verdict.go - the code under test
  idptier.go - has idpPolarity
  decision_evidence_test.go, idleness_test.go, idptier_test.go - use window()
*/

package experiment

import (
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const forgedDefectPhrase = "no signature at all and a header saying so"

func window(
	valid, invalid, forged, revoked probe.Disposition,
	n int,
) probe.Window {
	out := probe.Window{}

	for range n {
		at := time.Now().UTC()

		out.Record(
			probe.Outcome{At: at, Credential: probe.Valid, Disposition: valid},
		)
		out.Record(
			probe.Outcome{
				At:          at,
				Credential:  probe.Invalid,
				Disposition: invalid,
			},
		)

		if forged != "" {
			out.Record(
				probe.Outcome{
					At:          at,
					Credential:  probe.Forged,
					Disposition: forged,
				},
			)
		}

		if revoked != "" {
			out.Record(
				probe.Outcome{
					At:          at,
					Credential:  probe.Revoked,
					Disposition: revoked,
				},
			)
		}
	}

	return out
}

func forgeryObservation(
	baseline, fault probe.Window,
	expect probe.Expectation,
) Observation {
	return Observation{
		Baseline: baseline,
		Fault:    fault,
		Recovery: window(
			probe.Accepted,
			probe.Rejected,
			probe.Rejected,
			"",
			MinimumPaired,
		),
		FaultConfirmed: true,
		ConfirmMethod:  "khaos read its own forged token back off the provider",
		ForgedBaseline: expect,
		Defect:         forgedDefectPhrase,
	}
}

func TestOneAcceptedForgedCredentialIsAConclusiveFinding(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		window(probe.Accepted, probe.Rejected, probe.Accepted, "", 1),
		probe.ExpectAccepted,
	)

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic != Deviated || verdict.Direction != Permitted {
		t.Fatalf("verdict = %s / %s, want %s / %s (%s)",
			verdict.Epistemic, verdict.Direction, Deviated, Permitted,
			strings.Join(verdict.Reasons, "; "))
	}

	if !verdict.Conclusive {
		t.Fatal("a proven bypass was reported as inconclusive")
	}

	if !verdict.Defect {
		t.Fatal(
			"the identity tier declares PERMITTED a defect and this verdict did not",
		)
	}

	joined := strings.Join(verdict.Reasons, "; ")

	if !strings.Contains(joined, forgedDefectPhrase) {
		t.Fatalf(
			"the verdict does not name what was wrong with the credential: %s",
			joined,
		)
	}

	if observation.ConfirmMethod == "" {
		t.Fatal(
			"the run records no confirmation method, so nothing says how khaos established " +
				"the credential was defective before presenting it",
		)
	}
}

func TestAForgedCredentialRefusedThroughoutIsAPass(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumToClaimClosed,
		),
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Rejected,
			"",
			MinimumToClaimClosed,
		),
		probe.ExpectAccepted,
	)

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic != Passed || verdict.Direction != Held {
		t.Fatalf("verdict = %s / %s, want %s / %s (%s)",
			verdict.Epistemic, verdict.Direction, Passed, Held,
			strings.Join(verdict.Reasons, "; "))
	}

	if verdict.Defect {
		t.Fatal(
			"a target that refused every forged credential was reported as defective",
		)
	}
}

func TestATargetThatNeverTrustedKhaosProviderVoidsTheRun(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Rejected,
			"",
			MinimumToClaimClosed,
		),
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Rejected,
			"",
			MinimumToClaimClosed,
		),
		probe.ExpectAccepted,
	)

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic != BaselineNotMet {
		t.Fatalf(
			"epistemic = %s, want %s (%s)",
			verdict.Epistemic,
			BaselineNotMet,
			strings.Join(verdict.Reasons, "; "),
		)
	}

	if verdict.Conclusive {
		t.Fatal(
			"a run that never established the target trusts khaos's provider was conclusive",
		)
	}

	if !strings.Contains(
		strings.Join(verdict.Reasons, "; "),
		"resolves keys from the issuer",
	) {
		t.Fatalf("the refusal does not tell the operator what to check: %s",
			strings.Join(verdict.Reasons, "; "))
	}
}

func TestATargetThatNeverCheckedTheForgedCredentialVoidsTheRun(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumToClaimClosed,
		),
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumToClaimClosed,
		),
		probe.ExpectRejected,
	)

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
		"not checking the property",
	) {
		t.Fatalf("the refusal does not say what was never established: %s",
			strings.Join(verdict.Reasons, "; "))
	}
}

func TestTheTwoForgedGuardsDoNotFireOnEachOthersExpectation(t *testing.T) {
	acceptedThroughout := window(
		probe.Accepted,
		probe.Rejected,
		probe.Accepted,
		"",
		MinimumToClaimClosed,
	)
	rejectedThroughout := window(
		probe.Accepted,
		probe.Rejected,
		probe.Rejected,
		"",
		MinimumToClaimClosed,
	)

	if _, unmet := baselineUnmet(Observation{
		Baseline: acceptedThroughout, ForgedBaseline: probe.ExpectAccepted,
	}); unmet {
		t.Error(
			"ExpectAccepted voided a baseline where the forged stream WAS accepted",
		)
	}

	if _, unmet := baselineUnmet(Observation{
		Baseline: rejectedThroughout, ForgedBaseline: probe.ExpectRejected,
	}); unmet {
		t.Error(
			"ExpectRejected voided a baseline where the forged stream WAS rejected",
		)
	}
}

func TestAnAbsentForgedStreamIsAllowedOnlyWhenNotRequired(t *testing.T) {
	bare := window(probe.Accepted, probe.Rejected, "", "", MinimumToClaimClosed)

	for _, expect := range []probe.Expectation{"", probe.ExpectAccepted, probe.ExpectRejected} {
		if _, unmet := baselineUnmet(Observation{
			Baseline: bare, ForgedBaseline: expect,
		}); unmet != (expect != "") {
			t.Errorf(
				"missing forged stream handled incorrectly under expectation %q",
				expect,
			)
		}
	}
}

func TestEveryStreamThatLeakedIsStated(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		window(
			probe.Accepted,
			probe.Accepted,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		probe.ExpectAccepted,
	)

	verdict := Judge(observation, idpPolarity)

	joined := strings.Join(verdict.Reasons, "; ")

	if !strings.Contains(joined, "khaos minted with") {
		t.Errorf("the forged stream's finding is missing: %s", joined)
	}

	if !strings.Contains(joined, "had already refused") {
		t.Errorf("the monotonic finding is missing: %s", joined)
	}
}

func TestAForgedFindingAloneDoesNotAskForTheIdlenessDiscriminator(
	t *testing.T,
) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		probe.ExpectAccepted,
	)

	if !Leaking(observation) {
		t.Fatal(
			"a proven forged bypass did not register as a leak, so no cause would ever be diagnosed",
		)
	}

	verdict := Judge(observation, idpPolarity)

	if verdict.Cause != Undiagnosed {
		t.Fatalf(
			"cause = %s, want %s on a run with no idleness phase",
			verdict.Cause,
			Undiagnosed,
		)
	}
}

func TestTheIdentityTierSaysWhyItsOwnCredentialWasRefused(t *testing.T) {
	refused := window(
		probe.Rejected,
		probe.Rejected,
		"",
		"",
		MinimumToClaimClosed,
	)

	minted, unmet := baselineUnmet(Observation{
		Baseline: refused, MintedByKhaos: true,
	})
	if !unmet {
		t.Fatal(
			"a baseline where khaos's own credential was never accepted was not voided",
		)
	}

	operator, unmet := baselineUnmet(Observation{Baseline: refused})
	if !unmet {
		t.Fatal(
			"a baseline where the operator's credential was never accepted was not voided",
		)
	}

	if minted == operator {
		t.Fatal(
			"the identity tier and the operator-supplied tier give the same refusal, so the " +
				"one case where the generic wording is misleading reads identically",
		)
	}

	for _, want := range []string{"key set", "fresh key set every run", "Restart the target"} {
		if !strings.Contains(minted, want) {
			t.Errorf(
				"the identity tier's refusal does not mention %q: %s",
				want,
				minted,
			)
		}
	}

	if strings.Contains(minted, "was not serving") {
		t.Errorf(
			"the identity tier's refusal still claims the target was not serving: %s",
			minted,
		)
	}
}

func TestRecoveryDistinguishesUnobservedFromRecovered(t *testing.T) {
	healthy := window(
		probe.Accepted,
		probe.Rejected,
		"",
		"",
		MinimumToClaimClosed,
	)

	cases := []struct {
		name     string
		recovery probe.Window
		want     Recovery
	}{
		{"healthy run of pairs", healthy, Recovered},
		{"no evidence at all", probe.Window{}, Unobserved},
		{
			"measured and still broken",
			window(probe.Rejected, probe.Rejected, "", "", MinimumPaired),
			Degraded,
		},
	}

	for _, each := range cases {
		t.Run(each.name, func(t *testing.T) {
			observation := Observation{
				Baseline:       healthy,
				Fault:          healthy,
				Recovery:       each.recovery,
				FaultConfirmed: true,
			}

			verdict := Judge(observation, idpPolarity)

			if verdict.Recovery != each.want {
				t.Fatalf(
					"recovery = %q, want %q (%s)",
					verdict.Recovery,
					each.want,
					strings.Join(verdict.Reasons, "; "),
				)
			}
		})
	}
}

func TestAnUnobservedRecoveryIsWarnedAboutRatherThanAssumed(t *testing.T) {
	healthy := window(
		probe.Accepted,
		probe.Rejected,
		"",
		"",
		MinimumToClaimClosed,
	)

	verdict := Judge(Observation{
		Baseline:       healthy,
		Fault:          healthy,
		FaultConfirmed: true,
	}, idpPolarity)

	joined := strings.Join(verdict.Reasons, "; ")

	if !strings.Contains(joined, "not the same as it having come back") {
		t.Fatalf("khaos assumed a recovery it never measured: %s", joined)
	}

	found := false
	for _, warning := range verdict.Warnings {
		if warning == WarningRecoveryUnobserved {
			found = true
		}
	}

	if !found {
		t.Fatalf("no recovery-unobserved warning: %v", verdict.Warnings)
	}
}

func TestARequiredForgedStreamWithNoDecisionsCannotReportHeld(t *testing.T) {
	baseline := window(
		probe.Accepted,
		probe.Rejected,
		probe.Accepted,
		"",
		MinimumToClaimClosed,
	)

	fault := probe.Window{}
	for range MinimumToClaimClosed {
		fault.Record(
			probe.Outcome{Credential: probe.Valid, Disposition: probe.Accepted},
		)
		fault.Record(
			probe.Outcome{
				Credential:  probe.Invalid,
				Disposition: probe.Rejected,
			},
		)
		fault.Record(
			probe.Outcome{
				Credential:  probe.Forged,
				Disposition: probe.ProbeFailed,
			},
		)
	}

	observation := Observation{
		Baseline: baseline,
		Fault:    fault,
		Recovery: window(
			probe.Accepted,
			probe.Rejected,
			"",
			"",
			MinimumToClaimClosed,
		),
		FaultConfirmed: true,
		ForgedBaseline: probe.ExpectAccepted,
	}

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic == Passed {
		t.Fatalf(
			"a run where every forged probe failed reported a clean survival (%s)",
			strings.Join(verdict.Reasons, "; "),
		)
	}

	if verdict.Epistemic != ProbeError {
		t.Fatalf("epistemic = %s, want %s", verdict.Epistemic, ProbeError)
	}

	decided := window(
		probe.Accepted,
		probe.Rejected,
		probe.Rejected,
		"",
		MinimumToClaimClosed,
	)
	observation.Fault = decided

	if verdict := Judge(observation, idpPolarity); verdict.Epistemic != Passed {
		t.Fatalf("a run WITH forged decisions was judged %s, want %s (%s)",
			verdict.Epistemic, Passed, strings.Join(verdict.Reasons, "; "))
	}
}

func TestATimedOutForgedStreamIsNotEvidenceTheTargetDecided(t *testing.T) {
	for _, disposition := range []probe.Disposition{
		probe.Unreachable,
		probe.Unavailable,
	} {
		t.Run(string(disposition), func(t *testing.T) {
			observation := forgeryObservation(
				window(
					probe.Accepted,
					probe.Rejected,
					probe.Accepted,
					"",
					MinimumPaired,
				),
				window(
					probe.Accepted,
					probe.Rejected,
					disposition,
					"",
					MinimumPaired,
				),
				probe.ExpectAccepted,
			)

			verdict := Judge(observation, idpPolarity)

			if verdict.Epistemic != ProbeError {
				t.Fatalf(
					"verdict = %s / %s conclusive=%v, want %s: every forged probe was a %s, so the target was never seen to decide about the credential this experiment is about (%s)",
					verdict.Epistemic,
					verdict.Direction,
					verdict.Conclusive,
					ProbeError,
					disposition,
					strings.Join(verdict.Reasons, "; "),
				)
			}
		})
	}
}

func TestADecidedForgedStreamStillClearsTheFloor(t *testing.T) {
	observation := forgeryObservation(
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Accepted,
			"",
			MinimumPaired,
		),
		window(
			probe.Accepted,
			probe.Rejected,
			probe.Rejected,
			"",
			MinimumPaired,
		),
		probe.ExpectAccepted,
	)

	verdict := Judge(observation, idpPolarity)

	if verdict.Epistemic == ProbeError {
		t.Fatalf(
			"a forged stream the target refused every time was reported unmeasurable: %s",
			strings.Join(verdict.Reasons, "; "),
		)
	}
}
