/*
©AngelaMos | 2026
trap_test.go

Tests for the list of DNS faults, and for which traps are refused

Docker's own resolver gives up after 4 seconds, which is why a delay of 3.999s
is fine and one of 4s is not.

Tests:
  The two faults that Docker hides are refused, with what to run instead
  Every other fault can be armed, and each one has a description of its own
  A delay from 4s on, an unknown kind, no name or no IPv4 address is refused
  No fault has a zero TTL by accident

Connects to:
  trap.go - the code under test
  helpers_test.go - has the name that the traps are for
*/

package dnsrv

import (
	"strings"
	"testing"
	"time"
)

func TestMaskedFaultsAreRefusedByName(t *testing.T) {
	for _, kind := range []Kind{Refused, Timeout} {
		t.Run(string(kind), func(t *testing.T) {
			err := Trap{Kind: kind, Host: testHost}.Validate()
			if err == nil {
				t.Fatal("accepted a fault khaos cannot deliver")
			}

			if !is(err, ErrMasked) {
				t.Fatalf("error %v, want %v", err, ErrMasked)
			}

			reason := MaskedReason(kind)
			for _, want := range []string{"embedded resolver", "dns."} {
				if !strings.Contains(reason, want) {
					t.Errorf("the refusal for %s never mentions %q: %s",
						kind, want, reason)
				}
			}
		})
	}
}

func TestEveryCatalogueKindIsEitherDeliverableOrExplained(t *testing.T) {
	for _, name := range Kinds() {
		kind := Kind(name)

		if Deliverable(kind) {
			if reason := MaskedReason(kind); reason != "" {
				t.Errorf("%s is deliverable and also carries a refusal: %s",
					kind, reason)
			}
			continue
		}

		if MaskedReason(kind) == "" {
			t.Errorf("%s is refused with no reason, so an operator is told no "+
				"and not why", kind)
		}
	}
}

func TestEveryKindDescribesItself(t *testing.T) {
	for _, name := range Kinds() {
		kind := Kind(name)

		described := Trap{Kind: kind, Host: testHost}.Describe("the-target")

		if described == describeUnknown {
			t.Errorf("%s has no description of its own", kind)
		}

		if !strings.Contains(described, "the-target") {
			t.Errorf("%s describes itself without naming the target: %s",
				kind, described)
		}
	}
}

func TestDelayCeilingIsEnforced(t *testing.T) {
	cases := []struct {
		delay  time.Duration
		accept bool
	}{
		{delay: 0, accept: true},
		{delay: time.Second, accept: true},
		{delay: 3900 * time.Millisecond, accept: true},
		{delay: MaxDelay, accept: true},
		{delay: 4 * time.Second, accept: false},
		{delay: 4100 * time.Millisecond, accept: false},
		{delay: 30 * time.Second, accept: false},
	}

	for _, test := range cases {
		t.Run(test.delay.String(), func(t *testing.T) {
			err := Trap{
				Kind:  SlowResponse,
				Host:  testHost,
				Delay: test.delay,
			}.Validate()

			if test.accept && err != nil {
				t.Fatalf("refused a deliverable delay: %v", err)
			}

			if !test.accept {
				if err == nil {
					t.Fatal("accepted a delay above the measured ceiling")
				}
				if !is(err, ErrDelayRange) {
					t.Errorf("error %v, want %v", err, ErrDelayRange)
				}
			}
		})
	}
}

func TestValidateRefusesWhatCannotBeArmed(t *testing.T) {
	cases := []struct {
		name string
		trap Trap
		want error
	}{
		{
			name: "unknown kind",
			trap: Trap{Kind: "not-a-fault", Host: testHost},
			want: ErrUnknownKind,
		},
		{
			name: "no host",
			trap: Trap{Kind: NXDomain},
			want: ErrNoHost,
		},
		{
			name: "redirect to something that is not an address",
			trap: Trap{
				Kind:    WrongAddress,
				Host:    testHost,
				Address: "not-an-address",
			},
			want: ErrBadAddress,
		},
		{
			name: "chain to an address no A query can be answered with",
			trap: Trap{Kind: CNAMEChain, Host: testHost, Address: "fd00::66"},
			want: ErrBadAddress,
		},
		{
			name: "redirect to an IPv4 address in IPv6 notation",
			trap: Trap{
				Kind:    WrongAddress,
				Host:    testHost,
				Address: "::ffff:203.0.113.9",
			},
			want: ErrBadAddress,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := test.trap.Validate()
			if err == nil {
				t.Fatal("accepted a trap that cannot be armed")
			}
			if !is(err, test.want) {
				t.Errorf("error %v, want %v", err, test.want)
			}
		})
	}
}

func TestTTLIsCarriedByEveryAnsweringKind(t *testing.T) {
	for _, name := range Kinds() {
		kind := Kind(name)

		if kind == TTLZero {
			continue
		}

		ttl := Trap{Kind: kind, Host: testHost}.ttl()

		if ttl == 0 {
			t.Errorf("%s serves a zero TTL, which reads exactly like %s",
				kind, TTLZero)
		}
	}
}
