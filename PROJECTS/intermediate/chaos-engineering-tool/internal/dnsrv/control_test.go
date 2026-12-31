/*
©AngelaMos | 2026
control_test.go

Negative controls, which are traps and answers that khaos has to refuse

The file is named after these, and not after control.go. Three of the tests use
answers made by hand, because the real resolver does not give all of them.

Tests:
  Arm refuses what Validate refuses, also over HTTP
  A resolver that khaos never armed does not confirm a fault
  A zero TTL is a fault only if the control name has another one
  A CNAME chain needs the right address at its end
  Neither truncation fault takes the answers of the other, or no TCP at all

Connects to:
  resolver.go, observe.go - the code under test
  helpers_test.go - starts the resolver, and one that khaos never armed
*/

package dnsrv

import (
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestArmValidates(t *testing.T) {
	cases := []struct {
		name string
		trap Trap
		want error
	}{
		{
			name: "a masked fault",
			trap: Trap{Kind: Refused, Host: testHost},
			want: ErrMasked,
		},
		{
			name: "a delay above the measured ceiling",
			trap: Trap{
				Kind:  SlowResponse,
				Host:  testHost,
				Delay: 30 * time.Second,
			},
			want: ErrDelayRange,
		},
		{
			name: "an unknown fault",
			trap: Trap{Kind: "not-a-fault", Host: testHost},
			want: ErrUnknownKind,
		},
		{
			name: "a redirect to something that is not an address",
			trap: Trap{Kind: WrongAddress, Host: testHost, Address: "nope"},
			want: ErrBadAddress,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			resolver, client := startResolver(t)

			if err := resolver.Arm(test.trap); !errors.Is(err, test.want) {
				t.Errorf("Arm error %v, want %v", err, test.want)
			}

			if _, err := client.Arm(t.Context(), test.trap); err == nil {
				t.Error("the control surface armed a trap Arm must refuse")
			}
		})
	}
}

func TestObserveRefutesAgainstAForeignResolver(t *testing.T) {
	foreign := testUpstreamServer(t)

	client := NewClient(foreign, "http://127.0.0.1:1", testNonce, testControl)

	observable, confirmed, err := client.Observe(trapFor(NXDomain))
	if err != nil {
		t.Fatalf("observe: %v", err)
	}

	if confirmed {
		t.Fatalf("confirmed NXDOMAIN against a resolver khaos never armed: %s",
			observable)
	}
}

func TestTTLObservationRequiresADifference(t *testing.T) {
	trap := Trap{Kind: TTLZero, Host: testHost}

	withTTL := func(ttl uint32) answer {
		record, err := dns.NewRR("x.test. 0 IN A 10.0.0.1")
		if err != nil {
			t.Fatalf("build record: %v", err)
		}
		record.Header().Ttl = ttl
		return answer{records: []dns.RR{record}}
	}

	_, confirmed, _ := ttlObservation(
		trap,
		withTTL(0),
		withTTL(HonestTTL),
		testControl,
	)
	if !confirmed {
		t.Error("did not confirm a zero TTL the control did not share")
	}

	_, confirmed, _ = ttlObservation(
		trap,
		withTTL(0),
		withTTL(0),
		testControl,
	)
	if confirmed {
		t.Error("confirmed a zero TTL where the CONTROL also carried zero, " +
			"which is not a difference and therefore not this fault")
	}
}

func TestAChainIsConfirmedByTheAddressAtItsEnd(t *testing.T) {
	trap := Trap{Kind: CNAMEChain, Host: testHost, Address: "203.0.113.9"}

	chainTo := func(addresses ...string) answer {
		t.Helper()

		records := []dns.RR{}
		for _, text := range []string{
			testHost + " 600 IN CNAME hop1.elsewhere.test.",
			"hop1.elsewhere.test. 600 IN CNAME hop2.elsewhere.test.",
		} {
			record, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
		}
		for _, address := range addresses {
			record, err := dns.NewRR(
				"hop2.elsewhere.test. 600 IN A " + address,
			)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
		}

		return answer{records: records}
	}

	for name, each := range map[string]struct {
		served answer
		want   bool
	}{
		"the address khaos was given": {chainTo(trap.Address), true},
		"another address":             {chainTo(testAddress), false},
		"no address":                  {chainTo(), false},
	} {
		t.Run(name, func(t *testing.T) {
			seen, confirmed, err := chainObservation(trap, each.served)
			if err != nil || confirmed != each.want {
				t.Fatalf(
					"confirmed = %v, want %v (%s, %v)",
					confirmed, each.want, seen, err,
				)
			}
		})
	}
}

func TestTruncationObservablesRejectEachOthersAnswers(t *testing.T) {
	resolved := func() answer {
		record, err := dns.NewRR("x.test. 600 IN A 10.0.0.1")
		if err != nil {
			t.Fatalf("build record: %v", err)
		}
		return answer{records: []dns.RR{record}}
	}

	completeTCP := resolved()
	truncatedEmptyTCP := answer{truncated: true}
	truncatedWithRecordsTCP := resolved()
	truncatedWithRecordsTCP.truncated = true
	unreachableTCP := answer{err: errors.New("connection refused")}
	servfailTCP := answer{rcode: dns.RcodeServerFailure}

	trap := Trap{Kind: Truncation, Host: testHost}
	noTCPTrap := Trap{Kind: TruncationNoTCP, Host: testHost}
	truncatedUDP := answer{truncated: true}
	plainUDP := resolved()

	cases := []struct {
		name    string
		confirm bool
		got     func() (string, bool, error)
	}{
		{
			name:    "truncation with a complete TCP answer confirms",
			confirm: true,
			got: func() (string, bool, error) {
				return truncObservation(trap, truncatedUDP, completeTCP)
			},
		},
		{
			name:    "truncation refutes an untruncated UDP answer",
			confirm: false,
			got: func() (string, bool, error) {
				return truncObservation(trap, plainUDP, completeTCP)
			},
		},
		{
			name:    "truncation refutes the no-TCP fault's TCP answer",
			confirm: false,
			got: func() (string, bool, error) {
				return truncObservation(trap, truncatedUDP, truncatedEmptyTCP)
			},
		},
		{
			name:    "truncation refutes an unreachable TCP path",
			confirm: false,
			got: func() (string, bool, error) {
				return truncObservation(trap, truncatedUDP, unreachableTCP)
			},
		},
		{
			name:    "no-TCP confirms a truncated empty TCP answer",
			confirm: true,
			got: func() (string, bool, error) {
				return truncNoTCPObservation(
					noTCPTrap, truncatedUDP, truncatedEmptyTCP,
				)
			},
		},
		{
			name:    "no-TCP refutes an unreachable TCP path",
			confirm: false,
			got: func() (string, bool, error) {
				return truncNoTCPObservation(
					noTCPTrap, truncatedUDP, unreachableTCP,
				)
			},
		},
		{
			name:    "no-TCP refutes a TCP answer that is not truncated",
			confirm: false,
			got: func() (string, bool, error) {
				return truncNoTCPObservation(
					noTCPTrap,
					truncatedUDP,
					servfailTCP,
				)
			},
		},
		{
			name:    "no-TCP refutes a truncated TCP answer that still resolves",
			confirm: false,
			got: func() (string, bool, error) {
				return truncNoTCPObservation(
					noTCPTrap, truncatedUDP, truncatedWithRecordsTCP,
				)
			},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			observable, confirmed, err := test.got()
			if err != nil {
				t.Fatalf("observe: %v", err)
			}
			if confirmed != test.confirm {
				t.Errorf("confirmed=%t, want %t: %s",
					confirmed, test.confirm, observable)
			}
		})
	}
}
