/*
©AngelaMos | 2026
observe_test.go

Tests that every certificate fault can be confirmed, but only if it is there

An inert authority remembers the trap and goes on with honest certificates.
Observe has to look at those and say no. An error would mean that it never
looked.

Tests:
  Every fault is confirmed, with a sentence about what was seen
  An inert authority confirms none of them
  Asking about another fault than the armed one is an error

Connects to:
  observe.go, observe_revocation.go, mutual.go - the code under test
  server_test.go - has listening(), and uses everyKindTrap() as well
  names_test.go, verify_test.go - use everyKindTrap()
*/

package pki

import (
	"context"
	"testing"
)

func everyKindTrap(kind Kind, host string) Trap {
	return Trap{
		Kind:   kind,
		Host:   host,
		Window: DefaultWindow,
		Bits:   DefaultWeakBits,
		Days:   DefaultExcessiveDays,
	}
}

func TestEveryTrapIsConfirmedByItsOwnObservable(t *testing.T) {
	for _, name := range Kinds() {
		kind := Kind(name)

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a := listening(t)

			if err := a.Arm(everyKindTrap(kind, a.Host())); err != nil {
				t.Fatalf("arm %s: %v", kind, err)
			}

			observable, confirmed, err := a.Observe(
				context.Background(),
				kind,
			)
			if err != nil {
				t.Fatalf("observe %s: %v", kind, err)
			}

			if !confirmed {
				t.Fatalf(
					"%s could not be confirmed, so khaos would apply this fault and then measure a target without knowing the fault landed",
					kind,
				)
			}

			if observable == "" {
				t.Fatalf(
					"%s confirmed with no observable, so the run would claim a fault landed without saying what khaos saw",
					kind,
				)
			}
		})
	}
}

func TestNoTrapIsConfirmedByAnInertAuthority(t *testing.T) {
	for _, name := range Kinds() {
		kind := Kind(name)

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a := listening(t)

			a.Inert(true)

			if err := a.Arm(everyKindTrap(kind, a.Host())); err != nil {
				t.Fatalf("arm %s while inert: %v", kind, err)
			}

			_, confirmed, err := a.Observe(context.Background(), kind)
			if err != nil {
				t.Fatalf(
					"%s errored instead of declining (%v); the oracle short-circuited and its observable was never exercised",
					kind,
					err,
				)
			}

			if confirmed {
				t.Fatalf(
					"%s was confirmed against an authority that armed nothing, so this oracle cannot tell a landed fault from no fault at all",
					kind,
				)
			}
		})
	}
}

func TestObserveRefusesATrapItDidNotArm(t *testing.T) {
	a := listening(t)

	if err := a.Arm(everyKindTrap(LeafExpired, a.Host())); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if _, _, err := a.Observe(
		context.Background(),
		RevokedViaCRL,
	); err == nil {
		t.Fatal(
			"observing revoked-via-crl against an authority with leaf-expired armed returned no error",
		)
	}
}
