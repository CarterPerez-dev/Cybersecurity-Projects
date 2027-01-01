/*
©AngelaMos | 2026
concurrent_rotation_test.go

Test that the zone can change while clients ask for the names in it

One goroutine arms and disarms a rotation 200 times, and another one reads the
zone and asks for the name meanwhile. CI runs the tests with -race, which finds
a lock that is missing.

Tests:
  The zone only has the old or the new address, and the old one at the end

Connects to:
  resolver.go - the code under test
  helpers_test.go - starts the resolver, and has both addresses
*/

package dnsrv

import (
	"sync"
	"testing"
)

func TestRotationAndLiveQueriesShareConsistentZoneState(t *testing.T) {
	resolver, client := startResolver(t)
	var workers sync.WaitGroup
	workers.Go(func() {
		for range 200 {
			if err := resolver.Arm(trapFor(AddressRotated)); err != nil {
				t.Error(err)
				return
			}
			resolver.Disarm()
		}
	})
	workers.Go(func() {
		for range 200 {
			zone := resolver.Zone()
			if address := zone[testHost]; address != testAddress &&
				address != testRotatedAddress {
				t.Errorf("unexpected zone address %q", address)
			}
			_ = client.ask(testHost, udpNet)
			_ = client.ask(testHost, tcpNet)
		}
	})
	workers.Wait()
	if resolver.Zone()[testHost] != testAddress {
		t.Fatal("disarm lost the original zone")
	}
}
