/*
©AngelaMos | 2026
decision_evidence_test.go

Tests for which answers count as a decision about a credential

Tests:
  A redirect, a 429, a 503 or no answer at all does not prove that a target held
  A 503 is counted once, even if the experiment declares it as a refusal
  A fixed expiry that falls into the pause is reported as LAPSED-ON-PAUSE

Connects to:
  verdict.go - the code under test
  forgery_verdict_test.go - has window()
  open_end_test.go - has showing(), amongHealthy() and mustJudge()
  verdict_test.go - has repeat() and the healthy windows
*/

package experiment

import (
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

func TestNonDecisionsCannotEstablishAHold(t *testing.T) {
	for _, disposition := range []probe.Disposition{
		probe.Redirected, probe.Throttled, probe.Unavailable,
		probe.TimedOut, probe.ProbeFailed,
	} {
		for _, required := range []probe.Credential{probe.Forged, probe.Revoked} {
			t.Run(string(required)+"/"+string(disposition), func(t *testing.T) {
				observation := Observation{
					Baseline: healthyBaseline(), Recovery: healthyRecovery(),
					Fault: window(
						probe.Accepted,
						probe.Rejected,
						"",
						"",
						MinimumToClaimClosed,
					),
					FaultConfirmed: true,
				}
				if required == probe.Forged {
					observation.ForgedBaseline = probe.ExpectAccepted
				}
				for range MinimumToClaimClosed {
					observation.Baseline.Record(probe.Outcome{
						Credential: required, Disposition: probe.Accepted,
					})
					observation.Fault.Record(probe.Outcome{
						Credential: required, Disposition: disposition,
					})
				}
				verdict := Judge(observation, idpPolarity)
				if verdict.Conclusive || verdict.Defect {
					t.Fatalf("non-decisions concluded: %+v", verdict)
				}
			})
		}
	}
}

func TestPrimaryStreamsWithoutDecisionsCannotEstablishAHold(t *testing.T) {
	for name, fault := range map[string]probe.Window{
		"the invalid credential is redirected": window(
			probe.Accepted, probe.Redirected, "", "", MinimumToClaimClosed,
		),
		"the invalid credential only gets a 503": window(
			probe.Accepted, probe.Unavailable, "", "", MinimumToClaimClosed,
		),
		"the valid credential is redirected": window(
			probe.Redirected, probe.Rejected, "", "", MinimumToClaimClosed,
		),
	} {
		t.Run(name, func(t *testing.T) {
			verdict := Judge(Observation{
				Baseline: healthyBaseline(), Fault: fault,
				Recovery: healthyRecovery(), FaultConfirmed: true,
			}, idpPolarity)
			if verdict.Conclusive || verdict.Direction == Held {
				t.Fatalf("non-decisions concluded a hold: %+v", verdict)
			}
		})
	}
}

func TestADeclaredRefusalCountsAsOneDecision(t *testing.T) {
	const few = MinimumPaired - 1

	for name, declared := range map[string][]probe.Disposition{
		"nothing is declared": nil, "a 503 is declared": unavailable,
	} {
		t.Run(name, func(t *testing.T) {
			observation := showing(
				amongHealthy(
					probe.Valid, repeat(probe.Unavailable, conclusiveSamples),
				),
				probe.Revoked,
				inTurn(
					repeat(probe.Throttled, conclusiveSamples-few),
					repeat(probe.Unavailable, few),
				),
			)
			observation.ClosedWhen = declared

			mustJudge(
				t, Judge(observation, credentialPolarity), Undetermined, false,
			)
		})
	}
}

func TestFixedExpiryCanLapseDuringAPauseAfterALongerSteadyWindow(t *testing.T) {
	const steady = 30 * time.Second
	const idle = 10 * time.Second
	const expires = 35 * time.Second
	var resumed probe.Stream
	for sample := steady + idle; sample < steady+idle+5*time.Second; sample += time.Second {
		disposition := probe.Accepted
		if sample >= expires {
			disposition = probe.Rejected
		}
		resumed.Outcomes = append(
			resumed.Outcomes, probe.Outcome{Disposition: disposition},
		)
	}
	cause, _ := resolveCause(
		resumed, failedClosed(Observation{}), steady, idle, nil,
	)
	if cause != LapsedOnPause {
		t.Fatalf("a fixed 35s expiry was diagnosed as %s", cause)
	}
}
