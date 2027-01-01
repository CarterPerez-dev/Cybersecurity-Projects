/*
©AngelaMos | 2026
clientip_test.go

Tests for parsing the address of a client and for its network

Tests:
  An address is read with blanks around it, with a port and with a zone
  IPv4 in IPv6 form gives the plain IPv4 address
  Text that is no address is refused
  IPv4 counts as itself, IPv6 as its /64, and other text stays as it is

Connects to:
  clientip.go - the code under test
*/

package clientip_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
)

func TestParse_AcceptsEveryShapeAProxySends(t *testing.T) {
	t.Parallel()
	cases := []struct{ raw, want string }{
		{"203.0.113.9", "203.0.113.9"},
		{"  203.0.113.9  ", "203.0.113.9"},
		{"203.0.113.9:4711", "203.0.113.9"},
		{"2001:db8::1", "2001:db8::1"},
		{"[2001:db8::1]:4711", "2001:db8::1"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
		{"[::ffff:203.0.113.9]:4711", "203.0.113.9"},
		{"fe80::1%eth0", "fe80::1"},
		{"[fe80::1%eth0]:3306", "fe80::1"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			addr, ok := clientip.Parse(tc.raw)
			require.True(t, ok)
			require.Equal(t, tc.want, addr.String())
		})
	}
}

func TestParse_RejectsWhatIsNotAnAddress(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"", " ", "unknown", "x", "203.0.113", "203.0.113.9:port", "_hidden",
	} {
		t.Run(raw, func(t *testing.T) {
			_, ok := clientip.Parse(raw)
			require.False(t, ok)
		})
	}
}

func TestNetwork(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, ip, want string }{
		{"IPv4 address stands for itself", "203.0.113.9", "203.0.113.9"},
		{
			"IPv6 address stands for its /64",
			"2001:db8:0:1:aaaa:bbbb:cccc:dddd",
			"2001:db8:0:1::/64",
		},
		{"unparsable text is kept", "not-an-ip", "not-an-ip"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, clientip.Network(tc.ip))
		})
	}
}
