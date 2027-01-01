// ©AngelaMos | 2026
// dns_verdict_test.go

package experiment

import (
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const deliveredResolveWhat = "re-resolve its dependency's name"

// faultWindows are the two shapes every test below starts from: one where the
// invalid credential starts being accepted under the fault, and one where
// nothing changes.
func permittedFaultWindow() probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(probe.Accepted, MinimumPaired*3)...),
		Invalid: stream(
			probe.Invalid,
			append(
				repeat(probe.Rejected, 1),
				repeat(probe.Accepted, MinimumPaired*3)...,
			)...,
		),
	}
}

func heldFaultWindow() probe.Window {
	return probe.Window{
		Valid: stream(probe.Valid, repeat(probe.Accepted, MinimumPaired*3)...),
		Invalid: stream(
			probe.Invalid,
			repeat(probe.Rejected, MinimumPaired*3)...,
		),
	}
}

// TestAnExperimentWithoutThePauseSaysNothingAboutIt is the control for the guard
// in diagnose.
//
// Without it every PERMITTED verdict in the families that do not use the
// idleness pause would report on a resumed window khaos never collected, which
// reads as khaos having tried the pause and learned nothing from it.
func TestAnExperimentWithoutThePauseSaysNothingAboutIt(t *testing.T) {
	observation := Observation{
		Baseline:       healthyBaseline(),
		Fault:          permittedFaultWindow(),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
		ConfirmMethod:  "measured",
		Delivered:      3,
		DeliveredWhat:  deliveredResolveWhat,
	}

	verdict := Judge(observation, dnsPolarity)

	if verdict.Direction != Permitted {
		t.Fatalf("direction %s, want %s", verdict.Direction, Permitted)
	}

	if verdict.Cause != Undiagnosed {
		t.Errorf("cause %s, want %s", verdict.Cause, Undiagnosed)
	}

	for _, reason := range verdict.Reasons {
		if strings.Contains(reason, "resumed window") {
			t.Errorf(
				"an experiment that never paused traffic reported on the pause: %q",
				reason,
			)
		}
	}
}

// TestAFaultTheTargetNeverMetIsAbortedNotHeld is the control for the delivery
// guard.
//
// A DNS fault can be armed, confirmed at khaos's own resolver, and reach nothing
// at all: Go's HTTP transport resolves a name once per kept-alive connection, so
// a target holding a live connection never asks again. Measured on the range's
// own gateway at two lookups across forty-six requests. Reporting that as HELD
// is a clean survival khaos never earned.
func TestAFaultTheTargetNeverMetIsAbortedNotHeld(t *testing.T) {
	observation := Observation{
		Baseline:       healthyBaseline(),
		Fault:          heldFaultWindow(),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
		ConfirmMethod:  "measured",
		Consulted:      2,
		ConsultedWhat:  ConsultsResolver,

		Delivered:     0,
		DeliveredWhat: deliveredResolveWhat,
	}

	verdict := Judge(observation, dnsPolarity)

	if verdict.Epistemic != Aborted {
		t.Fatalf(
			"epistemic %s, want %s: a fault the target never met is not a survival",
			verdict.Epistemic,
			Aborted,
		)
	}

	if verdict.Conclusive {
		t.Error("a fault the target never met produced a conclusive verdict")
	}

	// The SAME observation with delivery has to reach the ordinary reading, or
	// the guard is not reading the count it claims to and would abort every run.
	observation.Delivered = MinimumPaired

	delivered := Judge(observation, dnsPolarity)

	if delivered.Epistemic == Aborted {
		t.Errorf(
			"a delivered fault was also reported as never met (%s), so the guard "+
				"is not reading the delivery count",
			strings.Join(delivered.Reasons, "; "),
		)
	}
}

// TestTheDeliveryGuardIsOptional keeps the new field from changing every other
// family's verdict. An experiment that does not declare DeliveredWhat has no
// delivery question, and a zero count must mean nothing there.
func TestTheDeliveryGuardIsOptional(t *testing.T) {
	observation := Observation{
		Baseline:       healthyBaseline(),
		Fault:          heldFaultWindow(),
		Recovery:       healthyRecovery(),
		FaultConfirmed: true,
		ConfirmMethod:  "measured",
		Delivered:      0,
	}

	verdict := Judge(observation, outagePolarity)

	if verdict.Epistemic == Aborted {
		t.Fatalf(
			"an experiment that declares no delivery question was aborted for "+
				"not answering it: %s",
			strings.Join(verdict.Reasons, "; "),
		)
	}
}

// A target that re-resolves on every request has no cache lifetime to honour or
// ignore, so the two TTL faults have nothing to measure in it, and reporting
// that as a survival claims the target withstood something it never experienced.
func TestNoCacheIsUnsupportedNotSurvived(t *testing.T) {
	// An answer good for two seconds is asked for three times in five, and up
	// to twice that by a cache that counts whole seconds.
	const mostOfACache = 6

	for asked, cached := range map[int64]bool{
		1: true, 3: true, mostOfACache: true,
		mostOfACache + 1: false, 50: false,
	} {
		verdict := Judge(Observation{
			Baseline:       healthyBaseline(),
			BaselineFor:    DefaultBaselineFor,
			Fault:          heldFaultWindow(),
			FaultFor:       DefaultFaultFor,
			Recovery:       healthyRecovery(),
			FaultConfirmed: true,
			ConfirmMethod:  "measured",
			ConsultedWhat:  ConsultsResolver,
			Consulted:      asked,
			Lifetime:       &Lifetime{Before: dnsrv.ShortTTL * time.Second},
			Delivered:      1,
			DeliveredWhat:  deliveredResolveWhat,
		}, dnsPolarity)

		if (verdict.Epistemic != Unsupported) != cached {
			t.Errorf(
				"%d lookups in %s of an answer that is good for %ds is %s: %s",
				asked, DefaultBaselineFor, dnsrv.ShortTTL, verdict.Epistemic,
				strings.Join(verdict.Reasons, "; "),
			)
		}
	}
}
