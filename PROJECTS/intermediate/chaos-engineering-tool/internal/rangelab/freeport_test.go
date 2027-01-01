/*
©AngelaMos | 2026
freeport_test.go

Tests that a port counts as free only if it is free on every address

127.0.0.2 stands in for the gateway of the Docker bridge, so no Docker is
needed. 192.0.2.1 is reserved for documentation and belongs to no machine, so
no port can be free there.

Tests:
  A port that is taken on one of the addresses is not free
  FreePort() really tries the addresses it gets, and needs none
  14 of the 18 ports from FreePorts() are checked to be free, high and different

Connects to:
  rangelab.go - has FreePort(), FreePorts() and freeOn(), the code under test
*/

package rangelab

import (
	"net"
	"testing"
)

func TestAPortTakenOnAnyRequiredAddressIsNotFree(t *testing.T) {
	const other = "127.0.0.2"

	probe, err := net.Listen("tcp", net.JoinHostPort(other, "0"))
	if err != nil {
		t.Skipf("this host has no second loopback address to bind: %v", err)
	}

	taken := probe.Addr().(*net.TCPAddr).Port

	defer func() { _ = probe.Close() }()

	if !freeOn(taken, []string{loopback}) {
		t.Skipf(
			"port %d is also taken on loopback, so this case is not set up",
			taken,
		)
	}

	if freeOn(taken, []string{loopback, other}) {
		t.Fatalf(
			"port %d read as free while something is listening on it at %s; a tier binding that address would fail where khaos said it would not",
			taken,
			other,
		)
	}
}

func TestFreePortActuallyTestsTheAddressesItIsGiven(t *testing.T) {
	const unbindable = "192.0.2.1"

	if _, err := net.Listen(
		"tcp",
		net.JoinHostPort(unbindable, "0"),
	); err == nil {
		t.Skip(
			"this host can bind TEST-NET-1, so it cannot stand in for an address no port is free on",
		)
	}

	if port, err := FreePort(unbindable); err == nil {
		t.Fatalf(
			"FreePort returned %d while checking an address it cannot bind any port on, so it is not testing the addresses it is given",
			port,
		)
	}

	if _, err := FreePort(); err != nil {
		t.Fatalf("FreePort with no extra addresses failed: %v", err)
	}
}

func TestFreePortsStillAnswersWithEveryPortDistinct(t *testing.T) {
	const other = "127.0.0.2"

	chosen, err := FreePorts(other)
	if err != nil {
		t.Fatalf("FreePorts: %v", err)
	}

	seen := map[int]bool{}

	for _, port := range []int{
		chosen.Gateway, chosen.Proxied, chosen.Proxy, chosen.Verifier,
		chosen.IdP, chosen.TLS, chosen.Authority, chosen.Dependency,
		chosen.DNS, chosen.DBGateway, chosen.Secret, chosen.Env,
		chosen.Authz, chosen.AuthzDep,
	} {
		if port < portFloor || port >= portCeil {
			t.Fatalf("port %d is outside the high range khaos picks from", port)
		}

		if seen[port] {
			t.Fatalf("port %d was handed out twice", port)
		}

		seen[port] = true

		if !freeOn(port, []string{loopback, other}) {
			t.Fatalf(
				"port %d was handed out while taken on one of the addresses it was checked against",
				port,
			)
		}
	}
}
