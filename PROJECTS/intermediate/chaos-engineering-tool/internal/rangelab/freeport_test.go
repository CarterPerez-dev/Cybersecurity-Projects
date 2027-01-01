/*
©AngelaMos | 2026
freeport_test.go

Tests that a port counts as free only if it is free on every address

127.0.0.2 stands in for the gateway of the Docker bridge, so no Docker is
needed. 192.0.2.1 is reserved for documentation and belongs to no machine, so
no port can be free there. A port that was picked is not tried again here: any
other program, such as the test of another package, may have taken it by then.

Tests:
  A port that is taken on one of the addresses is not free
  FreePort() and FreePorts() really try the addresses they get, and need none
  FreePorts() gives each field of Ports a high port of its own

Connects to:
  rangelab.go - has FreePort(), FreePorts() and freeOn(), the code under test
*/

package rangelab

import (
	"net"
	"reflect"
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

	if chosen, err := FreePorts(unbindable); err == nil {
		t.Fatalf(
			"FreePorts returned %+v while checking an address it cannot bind any port on, so it is not passing the addresses on",
			chosen,
		)
	}

	if _, err := FreePort(); err != nil {
		t.Fatalf("FreePort with no extra addresses failed: %v", err)
	}
}

func TestFreePortsFillsEveryFieldWithAPortOfItsOwn(t *testing.T) {
	chosen, err := FreePorts()
	if err != nil {
		t.Fatalf("FreePorts: %v", err)
	}

	ports := reflect.ValueOf(chosen)
	owner := map[int64]string{}

	for i := range ports.NumField() {
		name, port := ports.Type().Field(i).Name, ports.Field(i).Int()

		if port < portFloor || port >= portCeil {
			t.Fatalf(
				"%s got port %d, which is outside the high range khaos picks from",
				name,
				port,
			)
		}

		if other, taken := owner[port]; taken {
			t.Fatalf("%s and %s both got port %d", other, name, port)
		}

		owner[port] = name
	}
}
