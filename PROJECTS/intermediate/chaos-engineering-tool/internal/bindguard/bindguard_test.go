/*
©AngelaMos | 2026
bindguard_test.go

Tests for the two checks of a listen address, without a real bridge

Addresses on a bridge or on another real interface are tested in proxy_test.go,
which looks for one of each on this machine and skips the test if there is none.

Tests:
  Check() refuses wildcards, hostnames, ports below 1024 and broken addresses
  It accepts loopback from port 1024 on, and on port 0
  The refusal of a wildcard says what it would have exposed
  Managed() accepts loopback and the gateways in its list, and nothing else

Connects to:
  bindguard.go - the code under test
*/

package bindguard

import (
	"errors"
	"strings"
	"testing"
)

const subject = "a listener under test"

func TestTheGuardRefusesWhatItMustAndAcceptsLoopback(t *testing.T) {
	for _, row := range []struct {
		name string
		addr string
		want bool
	}{
		{name: "an ipv4 wildcard", addr: "0.0.0.0:45999", want: false},
		{name: "a bare port", addr: ":45999", want: false},
		{name: "an ipv6 wildcard", addr: "[::]:45999", want: false},
		{name: "a privileged port", addr: "127.0.0.1:80", want: false},
		{name: "the last privileged port", addr: "127.0.0.1:1023", want: false},
		{name: "not a host and port", addr: "not-an-address", want: false},
		{name: "a hostname rather than an ip", addr: "localhost:45999", want: false},
		{name: "no port at all", addr: "127.0.0.1", want: false},
		{name: "loopback on a high port", addr: "127.0.0.1:45999", want: true},
		{name: "loopback on an ephemeral port", addr: "127.0.0.1:0", want: true},
		{
			name: "the first unprivileged port",
			addr: "127.0.0.1:1024",
			want: true,
		},
		{name: "ipv6 loopback", addr: "[::1]:45999", want: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := Check(row.addr, subject)

			if row.want && err != nil {
				t.Fatalf(
					"%s was refused (%v); a guard that refuses an address khaos has to use stops the tier from running at all",
					row.addr,
					err,
				)
			}

			if row.want {
				return
			}

			if err == nil {
				t.Fatalf("%s was accepted", row.addr)
			}

			if !errors.Is(err, ErrUnsafeBind) {
				t.Fatalf("%s: err = %v, want ErrUnsafeBind", row.addr, err)
			}
		})
	}
}

func TestAWildcardRefusalNamesTheSubject(t *testing.T) {
	err := Check("0.0.0.0:45999", subject)
	if err == nil {
		t.Fatal("a wildcard was accepted")
	}

	if !strings.Contains(err.Error(), subject) {
		t.Fatalf(
			"the refusal does not say what it was about to expose: %v",
			err,
		)
	}
}

func TestManagedTakesTheAllowedSetFromTheDaemon(t *testing.T) {
	gateways := []string{"172.17.0.1", "10.244.244.1"}

	for _, row := range []struct {
		name string
		addr string
		set  []string
		want bool
	}{
		{
			name: "a gateway the daemon manages",
			addr: "172.17.0.1:45999",
			set:  gateways,
			want: true,
		},
		{
			name: "another one it manages",
			addr: "10.244.244.1:45999",
			set:  gateways,
			want: true,
		},
		{
			name: "loopback, which needs no daemon",
			addr: "127.0.0.1:45999",
			set:  nil,
			want: true,
		},
		{
			name: "a CNI pod bridge, which carries the sysfs marker",
			addr: "10.42.0.1:45999",
			set:  gateways,
			want: false,
		},
		{
			name: "a host interface enslaved to a bridge",
			addr: "192.168.1.183:45999",
			set:  gateways,
			want: false,
		},
		{
			name: "an empty set is a refusal, not a pass",
			addr: "172.17.0.1:45999",
			set:  nil,
			want: false,
		},
		{
			name: "a wildcard, which names no address at all",
			addr: "0.0.0.0:45999",
			set:  gateways,
			want: false,
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := Managed(row.addr, subject, row.set)

			if row.want && err != nil {
				t.Fatalf("%s was refused: %v", row.addr, err)
			}

			if row.want {
				return
			}

			if err == nil {
				t.Fatalf("%s was accepted", row.addr)
			}

			if !errors.Is(err, ErrUnsafeBind) {
				t.Fatalf("%s: err = %v, want ErrUnsafeBind", row.addr, err)
			}
		})
	}
}
