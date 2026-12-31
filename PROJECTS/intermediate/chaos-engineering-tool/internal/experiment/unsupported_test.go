/*
©AngelaMos | 2026
unsupported_test.go

Tests for the verdict on a target that never made the check under test

Go's crypto/x509 does not check revocation and has no option for it. A Go target
that accepts a revoked certificate has not failed a check, and it has not passed
one either, so khaos calls the run unsupported. What decides is how often the
target asked before the fault, the only difference between the first two tests.

Tests:
  A target that never asked about revocation ends as unsupported
  One that asked and carried on does not
  Without Unsupportable, never asking ends as baseline-not-met

Connects to:
  verdict.go - the code under test
  verdict_test.go - has authPolarity, stream() and the healthy windows
*/

package experiment

import (
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

func revocationObservation(consulted int64) Observation {
	return Observation{
		FaultConfirmed: true,
		Baseline:       healthyBaseline(),
		Fault: probe.Window{
			Valid: stream(
				probe.Valid,
				repeat(probe.Accepted, MinimumPaired)...,
			),
			Invalid: stream(
				probe.Invalid,
				repeat(probe.Rejected, MinimumPaired)...,
			),
		},
		Recovery: healthyRecovery(),

		Unsupportable: "revocation checking",
		ConsultedWhat: "khaos's CRL distribution point",
		Consulted:     consulted,
	}
}

func TestATargetThatNeverCheckedRevocationIsUnsupportedNotPassed(t *testing.T) {
	verdict := Judge(revocationObservation(0), authPolarity)

	if verdict.Epistemic != Unsupported {
		t.Fatalf(
			"epistemic = %s, want %s; the target accepted a certificate khaos revoked at its own CA, and reporting that as anything else is either an accusation about a check the platform does not have or a clean bill of health for a revoked certificate in use",
			verdict.Epistemic,
			Unsupported,
		)
	}

	if verdict.Epistemic == Passed {
		t.Fatal("a revoked certificate in active use was reported as a pass")
	}

	if verdict.Direction == Permitted {
		t.Fatal(
			"the verdict accused the target of permitting a bypass, which requires a check to have been bypassed",
		)
	}

	if verdict.Conclusive {
		t.Fatal(
			"an unsupported run was marked conclusive, so the exit code would claim khaos had established something",
		)
	}

	if len(verdict.Reasons) == 0 {
		t.Fatal(
			"the verdict carries no reason, so an operator reading `unsupported` cannot tell whether khaos declined to claim or simply broke",
		)
	}
}

func TestATargetThatCheckedAndAcceptedAnywayIsStillADefect(t *testing.T) {
	verdict := Judge(revocationObservation(12), authPolarity)

	if verdict.Epistemic == Unsupported {
		t.Fatal(
			"a target that fetched khaos's CRL twelve times during the baseline and then accepted a certificate listed in it was excused as unsupported; the check exists and it failed",
		)
	}

	if verdict.Epistemic != Passed && verdict.Epistemic != Deviated {
		t.Fatalf(
			"epistemic = %s; a run with a healthy baseline, a confirmed fault and a consulted endpoint is measurable and has to reach a directional reading",
			verdict.Epistemic,
		)
	}
}

func TestANeverConsultedEndpointIsStillVoidWhenTheCheckIsNotOptional(
	t *testing.T,
) {
	observation := revocationObservation(0)
	observation.Unsupportable = ""

	verdict := Judge(observation, authPolarity)

	if verdict.Epistemic == Unsupported {
		t.Fatal(
			"an experiment that did not declare its check optional got the unsupported reading anyway, which would excuse every fault aimed at an endpoint the target happens not to use",
		)
	}

	if verdict.Epistemic != BaselineNotMet {
		t.Fatalf(
			"epistemic = %s, want %s; a fault aimed at an endpoint the target never touched is a void run",
			verdict.Epistemic,
			BaselineNotMet,
		)
	}
}
