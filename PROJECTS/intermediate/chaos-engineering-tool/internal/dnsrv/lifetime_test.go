/*
©AngelaMos | 2026
lifetime_test.go

Tests for how long an answer may be kept, and for how lookups are counted

Before a fault in the lifetime, khaos serves the address for only 2 seconds. With
the usual 10 minutes, a target that keeps answers would not ask again in time.

Tests:
  A name has the short lifetime, then the one of the fault, then the usual one
  Before any other fault it has the usual one
  A resolver that cannot shorten it is refused with ErrOldResolver
  A lookup for IPv4 and IPv6 together counts once

Connects to:
  client.go, resolver.go - have Prepare() and the counter
  trap.go - has the lifetimes
  helpers_test.go - starts the resolver
*/

package dnsrv

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
)

func servedTTL(t *testing.T, client *Client, name string) uint32 {
	t.Helper()

	reply := ask(t, client, name, udpNet)
	if !reply.resolved() {
		t.Fatalf("%s did not resolve: %+v", name, reply)
	}

	return firstTTL(reply.ttls())
}

func TestAFaultAboutLifetimesIsMeasuredAgainstAShortOne(t *testing.T) {
	resolver, client := startResolver(t)
	trap := Trap{Kind: TTLLong, Host: testHost, HonestTTL: ShortTTL}

	if err := client.Prepare(t.Context(), trap); err != nil {
		t.Fatal(err)
	}
	if got := servedTTL(t, client, testHost); got != ShortTTL {
		t.Fatalf(
			"the baseline serves %d, so a target that honours it does not ask again inside the fault window",
			got,
		)
	}
	if got := servedTTL(t, client, testControl); got != HonestTTL {
		t.Fatalf("a name nobody asked about is served with %d", got)
	}

	mustArm(t, client, trap)
	if got := servedTTL(t, client, testHost); got != LongTTL {
		t.Fatalf("the fault serves %d", got)
	}
	if seen, confirmed, err := client.Observe(trap); err != nil || !confirmed {
		t.Fatalf("confirmed = %v (%s), err = %v", confirmed, seen, err)
	}

	resolver.Disarm()
	if got := servedTTL(t, client, testHost); got != HonestTTL {
		t.Fatalf("khaos left the zone serving %d", got)
	}
}

func TestPreparingAnyOtherFaultLeavesTheZoneAsItIs(t *testing.T) {
	_, client := startResolver(t)
	mustArm(t, client, trapFor(NXDomain))

	if err := client.Prepare(t.Context(), trapFor(ServFail)); err != nil {
		t.Fatal(err)
	}
	if got := servedTTL(t, client, testHost); got != HonestTTL {
		t.Fatalf("served %d", got)
	}
}

func TestAResolverThatCannotShortenTheLifetimeIsRefusedByName(t *testing.T) {
	older := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = w.Write([]byte(`{"armed":"","host":"` + testHost + `"}`))
		},
	))
	t.Cleanup(older.Close)

	err := NewClient("", older.URL, testNonce, testControl).Prepare(
		t.Context(), Trap{Kind: TTLZero, Host: testHost, HonestTTL: ShortTTL},
	)
	if !errors.Is(err, ErrOldResolver) {
		t.Fatalf(
			"err = %v, and the run goes on to a verdict about nothing",
			err,
		)
	}
}

func TestOneLookupForBothAddressFamiliesIsCountedOnce(t *testing.T) {
	resolver, client := startResolver(t)

	const lookups = 3
	for range lookups {
		for _, family := range []uint16{dns.TypeA, dns.TypeAAAA} {
			question := new(dns.Msg)
			question.SetQuestion(testHost, family)
			if _, err := dns.Exchange(question, client.DNS); err != nil {
				t.Fatal(err)
			}
		}
	}

	if got := resolver.Queries("127.0.0.1", testHost); got != lookups {
		t.Fatalf("%d lookups were counted as %d", lookups, got)
	}
}
