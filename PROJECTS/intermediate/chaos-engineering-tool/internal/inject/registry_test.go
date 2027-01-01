/*
©AngelaMos | 2026
registry_test.go

Tests for what holds for every fault in the registry, and for the restart

Tests:
  Every fault can describe itself before it has a plan
  A restart can be looked up for a revert, but `khaos inject` does not offer it

Connects to:
  registry.go - the code under test
*/

package inject

import (
	"slices"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
)

func TestEveryMutatorCanDescribeWithoutAPlan(t *testing.T) {
	for kind, mutator := range registry {
		t.Run(kind, func(t *testing.T) {
			got := mutator.Describe(Env{}, dockerx.Target{Name: "target"})
			if got == "" {
				t.Fatal("mutator has no description before planning")
			}
		})
	}
}

func TestAnObligationKindIsResolvableButNeverOffered(t *testing.T) {
	if _, err := Lookup(KindRestart); err != nil {
		t.Fatalf(
			"%s does not resolve, so a reclaim cannot undo a restart khaos left half-done: %v",
			KindRestart,
			err,
		)
	}

	if slices.Contains(DirectKinds(), KindRestart) {
		t.Errorf(
			"`khaos inject` offers %s, which is khaos's own recovery bookkeeping rather than a fault",
			KindRestart,
		)
	}
}
