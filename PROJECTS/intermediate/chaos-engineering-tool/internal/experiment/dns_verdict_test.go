/*
©AngelaMos | 2026
dns_verdict_test.go

Tests for the verdict on a DNS fault that the target may not have met

Tests:
  A fault that the target never met makes the run void
  An experiment that does not count the lookups is judged without them
  More than 6 lookups in a baseline of 5 seconds mean that there is no cache
  A run without a pause says nothing about one

Connects to:
  verdict.go, lifetime.go - the code under test
  dnstier.go - has dnsPolarity
  verdict_test.go - has stream(), repeat() and the healthy windows
  rotation_test.go - uses heldFaultWindow() as well
*/

package experiment

import (
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const deliveredResolveWhat = "re-resolve its dependency's name"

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

func TestNoCacheIsUnsupportedNotSurvived(t *testing.T) {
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
