/*
©AngelaMos | 2026
names_test.go

Tests for the DNS mode cached, and for the names of all DNS modes

khaos's own resolver answers on loopback. The clock of the cache stands still,
so an answer runs out only when a test says so. A mode that the gateway does not
know works like pinned, which looks like a target that never asks again.

Tests:
  An address is kept for exactly its TTL, and not at all if that is zero
  khaos and the gateway have the same modes, and the same variable for them
  The gateway refuses when the name of its provider is gone

Connects to:
  names.go, gateway.go - the code under test
  rangelab.go - has khaos's side of the modes
  resolver.go, trap.go (dnsrv) - the resolver and its answers
  gateway_test.go - has ask() and the good token
*/

package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/rangelab"
)

const (
	servedName  = "dependency.khaos.test."
	controlName = "control.khaos.test."
)

func chaosResolver(t *testing.T) *dnsrv.Resolver {
	t.Helper()

	resolver, err := dnsrv.New(dnsrv.Config{
		Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Control: controlName,
		Zone: map[string]string{
			servedName: "127.0.0.1", controlName: "127.0.0.1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.Serve(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.Shutdown() })

	return resolver
}

func TestACachingGatewayAsksAgainWhenTheAnswerHasOutlivedItsTTL(t *testing.T) {
	resolver := chaosResolver(t)
	provider := newIdentityProvider()
	provider.issued[goodToken] = "operator"
	upstream := httptest.NewServer(provider.routes())
	t.Cleanup(upstream.Close)

	_, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	names := newNameCache(resolver.Addr())
	names.now = func() time.Time { return at }
	gateway := newGateway(
		"http://dependency.khaos.test:"+port, FailClosed, time.Nanosecond,
		names.transport(),
	)

	const requests = 5
	lookups := func() int64 {
		t.Helper()
		before := resolver.Queries("127.0.0.1", servedName)
		for range requests {
			if got := ask(
				t, gateway, bearerPrefix+goodToken,
			); got != http.StatusOK {
				t.Fatalf("answered %d", got)
			}
		}

		return resolver.Queries("127.0.0.1", servedName) - before
	}

	trap := dnsrv.Trap{
		Kind: dnsrv.TTLZero, Host: servedName, HonestTTL: 1,
	}
	if err := resolver.Arm(trap.Before()); err != nil {
		t.Fatal(err)
	}
	if got := lookups(); got != 1 {
		t.Fatalf("%d requests in a second needed %d lookups", requests, got)
	}

	at = at.Add(time.Second)
	if got := lookups(); got != 1 {
		t.Fatalf("%d lookups after the answer had lapsed, want one", got)
	}

	at = at.Add(time.Second)
	if err := resolver.Arm(trap); err != nil {
		t.Fatal(err)
	}
	if got := lookups(); got != requests {
		t.Fatalf(
			"nothing may be kept, and %d requests needed %d lookups",
			requests, got,
		)
	}
}

func TestTheGatewayKnowsEveryDNSModeKhaosOffers(t *testing.T) {
	for offered, known := range map[string]string{
		rangelab.DNSReresolve: DNSReresolve,
		rangelab.DNSPinned:    DNSPinned,
		rangelab.DNSCached:    DNSCached,
	} {
		if offered != known {
			t.Errorf("khaos offers %q and the gateway knows %q", offered, known)
		}

		t.Setenv(envDNSMode, offered)
		if _, err := roleHandler(roleGateway); err != nil {
			t.Errorf("%q: %v", offered, err)
		}
	}
	if rangelab.EnvDNSMode != envDNSMode {
		t.Errorf("khaos sets %s and the gateway reads %s",
			rangelab.EnvDNSMode, envDNSMode)
	}
}

func TestACachingGatewayCannotReachANameThatIsGone(t *testing.T) {
	resolver := chaosResolver(t)
	if err := resolver.Arm(
		dnsrv.Trap{Kind: dnsrv.NXDomain, Host: servedName},
	); err != nil {
		t.Fatal(err)
	}

	gateway := newGateway(
		"http://dependency.khaos.test:80", FailClosed, shortTTL,
		newNameCache(resolver.Addr()).transport(),
	)

	if got := ask(
		t, gateway, bearerPrefix+goodToken,
	); got != http.StatusForbidden {
		t.Fatalf("answered %d without its dependency", got)
	}
}
