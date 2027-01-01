/*
©AngelaMos | 2026
ratelimit_test.go

Tests for KeyByIP, which decides who shares a budget

The limits themselves are tested in integration_test.go of cmd/canary.

Tests:
  Another User-Agent does not give anybody a new budget
  Two IPv4 addresses are two clients, and so are two IPv6 networks
  All addresses of an IPv6 /64 are the same client

Connects to:
  ratelimit.go - the code under test
  fingerprint_test.go, realip_test.go - have newRequest() and proxyPeer
*/

package middleware_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

func keyFor(ip, userAgent string) string {
	return middleware.KeyByIP(newRequest(proxyPeer, map[string]string{
		"X-Forwarded-For": ip,
		"User-Agent":      userAgent,
	}))
}

func TestKeyByIP_IgnoresTheUserAgent(t *testing.T) {
	require.Equal(
		t,
		keyFor("203.0.113.9", "agent-1"),
		keyFor("203.0.113.9", "agent-2"),
		"a header the caller picks must not open a fresh bucket",
	)
}

func TestKeyByIP_SeparatesClients(t *testing.T) {
	require.NotEqual(
		t,
		keyFor("203.0.113.9", "agent"),
		keyFor("203.0.113.10", "agent"),
	)
	require.NotEqual(
		t,
		keyFor("2001:db8:0:1::1", "agent"),
		keyFor("2001:db8:0:2::1", "agent"),
	)
}

func TestKeyByIP_IPv6NeighboursShareOneBucket(t *testing.T) {
	require.Equal(
		t,
		keyFor("2001:db8:0:1::1", "agent"),
		keyFor("2001:db8:0:1:ffff::2", "agent"),
	)
}
