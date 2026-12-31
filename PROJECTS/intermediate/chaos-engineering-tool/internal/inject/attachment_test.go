/*
©AngelaMos | 2026
attachment_test.go

Tests for comparing a reconnected network endpoint with the recorded one

Tests:
  An endpoint with the same ID has to match the record field by field
  An address that Docker chose is not asked for again
  The aliases may come back in another order
  A new endpoint may have another MAC, but it has to keep a pinned address

Connects to:
  registry.go - has attachment and verify(), the code under test
*/

package inject

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/network"
)

func TestAttachedNetworkMustMatchTheRecordedEndpoint(t *testing.T) {
	before := attachment{
		Network: "fixture", Aliases: []string{"api", "worker"},
		EndpointID: "original", MacAddress: "02:42:ac:16:00:08",
		Address: netip.MustParseAddr("172.22.0.8"), GwPriority: 5,
		DriverOpts: map[string]string{"test": "original"},
	}
	if before.settings().IPAMConfig != nil {
		t.Fatal("a dynamically allocated address became an explicit IP request")
	}
	original := func() *network.EndpointSettings {
		current := before.settings()
		current.EndpointID = before.EndpointID
		current.IPAddress = before.Address
		return current
	}
	for _, test := range []struct {
		field  string
		change func(*network.EndpointSettings)
	}{
		{"aliases", func(e *network.EndpointSettings) { e.Aliases = []string{"other"} }},
		{"IPv4 address", func(e *network.EndpointSettings) { e.IPAddress = netip.MustParseAddr("172.22.0.9") }},
		{"gateway priority", func(e *network.EndpointSettings) { e.GwPriority = 0 }},
		{"driver options", func(e *network.EndpointSettings) { e.DriverOpts = nil }},
		{"MAC address", func(e *network.EndpointSettings) { e.MacAddress = network.HardwareAddr{} }},
	} {
		t.Run(test.field, func(t *testing.T) {
			current := original()
			test.change(current)
			err := before.verify(current)
			if err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("endpoint drift was not named: %v", err)
			}
		})
	}
	current := original()
	current.Aliases = []string{"worker", "api"}
	if err := before.verify(current); err != nil {
		t.Fatalf("matching endpoint refused: %v", err)
	}
	current.EndpointID = "recreated"
	if err := current.MacAddress.UnmarshalText(
		[]byte("02:42:ac:16:00:09"),
	); err != nil {
		t.Fatal(err)
	}
	if err := before.verify(current); err != nil {
		t.Fatalf("allocated MAC on a recreated endpoint refused: %v", err)
	}
}

func TestAPinnedAddressHasToComeBackOnARecreatedEndpoint(t *testing.T) {
	before := attachment{
		Network: "fixture", EndpointID: "original",
		Address: netip.MustParseAddr("172.22.0.8"),
		IPv6:    netip.MustParseAddr("fd00::8"),
		IPAMConfig: &network.EndpointIPAMConfig{
			IPv4Address: netip.MustParseAddr("172.22.0.8"),
			IPv6Address: netip.MustParseAddr("fd00::8"),
		},
	}
	restored := func() *network.EndpointSettings {
		current := before.settings()
		current.EndpointID = "recreated"
		current.IPAddress = before.Address
		current.GlobalIPv6Address = before.IPv6
		return current
	}

	if err := before.verify(restored()); err != nil {
		t.Fatalf("a pinned address that came back was refused: %v", err)
	}

	for field, move := range map[string]func(*network.EndpointSettings){
		"IPv4 address": func(e *network.EndpointSettings) {
			e.IPAddress = netip.MustParseAddr("172.22.0.9")
		},
		"IPv6 address": func(e *network.EndpointSettings) {
			e.GlobalIPv6Address = netip.MustParseAddr("fd00::9")
		},
	} {
		t.Run(field, func(t *testing.T) {
			current := restored()
			move(current)

			err := before.verify(current)
			if err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("the operator pinned this address: %v", err)
			}
		})
	}
}
