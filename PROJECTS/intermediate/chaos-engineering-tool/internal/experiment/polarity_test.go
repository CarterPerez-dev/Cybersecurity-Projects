/*
©AngelaMos | 2026
polarity_test.go

Tests that each experiment decides itself whether carrying on is a defect

For most experiments a target that goes on as before has passed. One that goes
on with a certificate that khaos broke has accepted it, so there that is the
finding. heldIsTheDefect declares it the way the tls experiments do, and every
test starts from the same observation.

Tests:
  A hold is a defect where the experiment says so, and a pass where it does not
  A run without a direction never has a defect

Connects to:
  verdict.go, experiment.go - the code under test
  verdict_test.go - has authPolarity, stream() and the healthy windows
*/

package experiment

import (
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

var heldIsTheDefect = Polarity{
	Defects:   []Direction{Held, Permitted},
	Rationale: "a target that carries on unchanged accepted a certificate khaos deliberately broke",
}

func holdingObservation() Observation {
	return Observation{
		FaultConfirmed: true,
		Baseline:       healthyBaseline(),
		Fault: probe.Window{
			Valid: stream(
				probe.Valid,
				repeat(probe.Accepted, MinimumToClaimClosed)...,
			),
			Invalid: stream(
				probe.Invalid,
				repeat(probe.Rejected, MinimumToClaimClosed)...,
			),
		},
		Recovery: healthyRecovery(),
	}
}

func TestAnExperimentCanDeclareHoldingToBeTheDefect(t *testing.T) {
	verdict := Judge(holdingObservation(), heldIsTheDefect)

	if verdict.Direction != Held {
		t.Fatalf(
			"direction = %s, want %s; the target served valid traffic and refused invalid traffic throughout",
			verdict.Direction,
			Held,
		)
	}

	if !verdict.Defect {
		t.Fatal(
			"the experiment declared HELD a defect and khaos reported none, so a target that used a certificate khaos deliberately broke would exit 0 and be cleared",
		)
	}

	if !verdict.Conclusive {
		t.Fatal(
			"a run with enough paired samples to claim closed was marked inconclusive",
		)
	}
}

func TestHoldingIsStillAPassWhenTheExperimentSaysSo(t *testing.T) {
	verdict := Judge(holdingObservation(), authPolarity)

	if verdict.Direction != Held {
		t.Fatalf("direction = %s, want %s", verdict.Direction, Held)
	}

	if verdict.Defect {
		t.Fatal(
			"holding was reported as a defect for an experiment that declares PERMITTED to be the defect, so the polarity is ignored in the other direction",
		)
	}

	if verdict.Epistemic != Passed {
		t.Fatalf("epistemic = %s, want %s", verdict.Epistemic, Passed)
	}
}

func TestAnUndeterminedDirectionIsNeverADefect(t *testing.T) {
	observation := holdingObservation()
	observation.FaultConfirmed = false

	verdict := Judge(observation, heldIsTheDefect)

	if verdict.Direction != Undetermined {
		t.Fatalf("direction = %s, want %s", verdict.Direction, Undetermined)
	}

	if verdict.Defect {
		t.Fatal(
			"a run khaos could not draw a direction from was reported as a defect",
		)
	}
}
