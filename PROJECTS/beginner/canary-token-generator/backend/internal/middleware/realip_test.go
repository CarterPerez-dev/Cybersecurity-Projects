/*
©AngelaMos | 2026
realip_test.go

Tests for the address of a client behind proxies, and for storable text

trustPrivateRanges trusts the same networks as the default in config.go.

Tests:
  The client is the last address in X-Forwarded-For that is no proxy
  Forged entries change nothing, also in a header line of their own
  An entry that is no address ends the search, and is never returned
  NUL and invalid UTF-8 are replaced, and a long text is cut

Connects to:
  realip.go - the code under test
  fingerprint_test.go - has newRequest()
  ratelimit_test.go - uses proxyPeer as well
*/

package middleware_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

const proxyPeer = "172.18.0.5:4444"

func trustPrivateRanges(t *testing.T) {
	t.Helper()
	require.NoError(t, middleware.SetTrustedProxyCIDRs([]string{
		"127.0.0.1/32",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}))
	t.Cleanup(middleware.ClearTrustedProxyCIDRs)
}

func TestRealIP_WalksForwardedForFromTheRight(t *testing.T) {
	trustPrivateRanges(t)
	cases := []struct{ name, forwarded, want string }{
		{
			"entry the client forged is ignored",
			"6.6.6.6, 203.0.113.9",
			"203.0.113.9",
		},
		{
			"trusted hop after the client is skipped",
			"6.6.6.6, 203.0.113.9, 172.18.0.7",
			"203.0.113.9",
		},
		{"client on the local network", "192.168.1.50", "192.168.1.50"},
		{
			"word where an address belongs",
			"unknown, 203.0.113.9",
			"203.0.113.9",
		},
		{
			"walk stops at a hop that is not an address",
			"203.0.113.9, unknown, 10.0.0.4",
			"10.0.0.4",
		},
		{"address with a port", "203.0.113.9:4711", "203.0.113.9"},
		{
			"IPv6 address with a port",
			"[2001:db8::9]:4711",
			"2001:db8::9",
		},
		{"IPv4-mapped IPv6 address", "::ffff:203.0.113.9", "203.0.113.9"},
		{"nothing usable falls back to the peer", "unknown", "172.18.0.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest(proxyPeer, map[string]string{
				"X-Forwarded-For": tc.forwarded,
			})
			require.Equal(t, tc.want, middleware.RealIP(r))
		})
	}
}

func TestRealIP_ReadsRepeatedForwardedForLinesAsOneList(t *testing.T) {
	trustPrivateRanges(t)
	r := newRequest(proxyPeer, nil)
	r.Header.Add("X-Forwarded-For", "6.6.6.6")
	r.Header.Add("X-Forwarded-For", "203.0.113.9")
	require.Equal(t, "203.0.113.9", middleware.RealIP(r))
}

func TestRealIP_HeaderThatIsNotAnAddressFallsThrough(t *testing.T) {
	trustPrivateRanges(t)
	r := newRequest(proxyPeer, map[string]string{
		"CF-Connecting-IP": "x",
		"X-Forwarded-For":  "unknown",
		"X-Real-IP":        "203.0.113.9",
	})
	require.Equal(t, "203.0.113.9", middleware.RealIP(r))
}

func TestRealIP_PeerIsStorable(t *testing.T) {
	trustPrivateRanges(t)
	cases := []struct{ remote, want string }{
		{"[fe80::1%eth0]:9999", "fe80::1"},
		{"[::ffff:203.0.113.9]:9999", "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.remote, func(t *testing.T) {
			require.Equal(t, tc.want, middleware.RealIP(
				newRequest(tc.remote, nil),
			))
		})
	}
}

func TestOptionalHeader_ReturnsTextPostgresAccepts(t *testing.T) {
	cases := []struct{ name, raw, want string }{
		{"invalid UTF-8", "curl\xff", "curl\uFFFD"},
		{"Latin-1 letter", "caf\xe9/1.0", "caf\uFFFD/1.0"},
		{"NUL", "a\x00b", "a\uFFFDb"},
		{"valid text is untouched", "Mozilla/5.0 \u00e9", "Mozilla/5.0 \u00e9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := middleware.OptionalHeader(tc.raw)
			require.NotNil(t, got)
			require.Equal(t, tc.want, *got)
		})
	}
}

func TestStorableText_IsBoundedAndStaysValidAtTheCut(t *testing.T) {
	const (
		maxBytes  = 1024
		runeBytes = len("\u20ac")
	)
	for _, prefix := range []string{"", "x", "xx"} {
		t.Run("prefix "+strconv.Quote(prefix), func(t *testing.T) {
			raw := prefix + strings.Repeat("\u20ac", 20_000)
			got := middleware.StorableText(raw)
			require.True(t, utf8.ValidString(got))
			require.LessOrEqual(t, len(got), maxBytes+runeBytes)
			require.Equal(
				t,
				raw[:maxBytes-runeBytes],
				got[:maxBytes-runeBytes],
			)
		})
	}
}
