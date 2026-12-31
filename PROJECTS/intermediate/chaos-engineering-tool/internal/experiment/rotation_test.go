/*
©AngelaMos | 2026
rotation_test.go

Tests for dns.ttl_rotate, which moves the dependency to another address

The question is whether the target asks for the name again. A target that does
not makes the other DNS runs void, but here that is the answer, so this
experiment goes without the guard that the others have.

Tests:
  The report says whether the rotation reached the target, and what moved
  A target that stays at the old address has held, and that is no bypass
  A run that rotated nothing says nothing about a rotation

Connects to:
  verdict.go, dnstier.go, dns.go - the code under test
  dns_verdict_test.go, verdict_test.go - have the windows
  params_test.go - has fill()
*/

package experiment

import (
	"strings"
	"testing"
)

const movedWhat = "moved dependency.khaos.test. to 10.244.244.20 in the zone"

func rotated(queriesDuringFault int64) Observation {
	return Observation{
		Baseline:       healthyBaseline(),
		Fault:          heldFaultWindow(),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
		RotatedWhat:    movedWhat,
		ConsultedWhat:  ConsultsResolver,
		Consulted:      2,
		Delivered:      queriesDuringFault,
	}
}

func TestTheRotationIsReportedInBothDirections(t *testing.T) {
	followed := Judge(rotated(74), dnsPolarity)

	if !hasReason(followed, "so the rotation reached it") {
		t.Fatalf(
			"a target that asked again was not told the rotation reached it: %v",
			followed.Reasons,
		)
	}

	unseen := Judge(rotated(0), dnsPolarity)

	if !hasReason(unseen, "ZERO during the fault window") {
		t.Fatalf(
			"a target that never asked again was not told the rotation missed it: %v",
			unseen.Reasons,
		)
	}

	for _, verdict := range []Verdict{followed, unseen} {
		if !hasReason(verdict, movedWhat) {
			t.Fatalf(
				"the reason does not name what khaos moved: %v",
				verdict.Reasons,
			)
		}
	}
}

func TestARotationThatMissedTheTargetIsNotCalledABypass(t *testing.T) {
	verdict := Judge(rotated(0), dnsPolarity)

	if verdict.Direction != Held {
		t.Fatalf(
			"a target that never saw the rotation was judged %s: %v",
			verdict.Direction,
			verdict.Reasons,
		)
	}

	if verdict.Defect {
		t.Fatalf("it was reported as a defect: %v", verdict.Reasons)
	}

	if !hasReason(verdict, "NOT a credential bypass") {
		t.Fatalf(
			"khaos did not say it was reporting no bypass, so a reader has to infer it: %v",
			verdict.Reasons,
		)
	}
}

func TestAnExperimentThatRotatedNothingSaysNothingAboutIt(t *testing.T) {
	observation := Observation{
		Baseline:       healthyBaseline(),
		Fault:          heldFaultWindow(),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
	}

	for _, reason := range Judge(observation, dnsPolarity).Reasons {
		if strings.Contains(reason, "in the zone") ||
			strings.Contains(reason, "rotation") {
			t.Fatalf(
				"an experiment that rotated nothing was told about one: %q",
				reason,
			)
		}
	}
}

func TestTheRotationIsExemptFromTheDeliveryGuard(t *testing.T) {
	definition, err := Lookup(NameDNSTTLRotate)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	spec, err := Build(definition.Name, fill(definition.Params), Timing{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	if spec.DeliveredWhat != "" {
		t.Fatalf(
			"the rotation declares the delivery guard (%q), which aborts the run on the very observation this experiment exists to measure",
			spec.DeliveredWhat,
		)
	}

	if spec.RotatedWhat == "" {
		t.Fatal(
			"the rotation declares no observable of its own, so a run that measured it would say nothing",
		)
	}

	guarded := 0

	for _, other := range Catalog() {
		if other.Family != FamilyDNS || other.Name == NameDNSTTLRotate {
			continue
		}

		built, err := Build(other.Name, fill(other.Params), Timing{})
		if err != nil {
			t.Fatalf("build %s: %v", other.Name, err)
		}

		if built.DeliveredWhat != "" {
			guarded++
		}
	}

	if guarded == 0 {
		t.Fatal(
			"no other DNS fault carries the delivery guard, so the exemption was applied to the whole family",
		)
	}

	if Judge(rotated(0), dnsPolarity).Epistemic != Passed {
		t.Fatalf(
			"a target that never asked again produced %s rather than a readable verdict",
			Judge(rotated(0), dnsPolarity).Epistemic,
		)
	}
}
