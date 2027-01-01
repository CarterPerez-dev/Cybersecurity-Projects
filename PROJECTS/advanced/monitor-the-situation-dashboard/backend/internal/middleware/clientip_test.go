/*
©AngelaMos | 2026
clientip_test.go

Tests for the address of a client, with and without proxies

Tests:
  Without trusted proxies both headers are ignored
  With trusted proxies the address is counted from the right of the header
  With more proxies than addresses the first address counts
  Without an address in X-Forwarded-For it comes from X-Real-IP or from the
    connection
  All addresses of an IPv6 /64 network count as one client
  An IPv4 address in IPv6 form is the same client as without it

Connects to:
  clientip.go - the code under test
  ratelimit.go - KeyByClientIP() makes the keys that are compared
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

func TestClientIP_TrustedHopsZero_IgnoresXFF(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Real-IP", "1.2.3.4")

	require.Equal(t, "10.0.0.5", middleware.ClientIP(r, 0))
}

func TestClientIP_TrustedHopsOne_PeelsRightmost(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 10.0.0.5")

	require.Equal(t, "10.0.0.5", middleware.ClientIP(r, 1))
}

func TestClientIP_TrustedHopsTwo_PeelsTwoFromRight(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 198.51.100.7, 10.0.0.5")

	require.Equal(t, "198.51.100.7", middleware.ClientIP(r, 2))
}

func TestClientIP_TrustedHopsExceedsList_ReturnsLeftmost(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 10.0.0.5")

	require.Equal(t, "203.0.113.1", middleware.ClientIP(r, 5))
}

func TestClientIP_TrustedHopsOne_NoXFF_FallsBackToRemoteAddr(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"

	require.Equal(t, "10.0.0.5", middleware.ClientIP(r, 1))
}

func TestClientIP_TrustedHopsOne_HonorsXRealIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Real-IP", "203.0.113.42")

	require.Equal(t, "203.0.113.42", middleware.ClientIP(r, 1))
}

func TestClientIP_TrustedHopsOne_AnEmptyEntryIsNoAddress(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, ")

	require.Equal(t, "10.0.0.5", middleware.ClientIP(r, 1))
}

func TestKeyByClientIP_CountsAnIPv6NetworkAsOneClient(t *testing.T) {
	requestFrom := func(ip string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-For", ip)
		return r
	}
	for _, tc := range []struct {
		one, other string
		sameClient bool
	}{
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"203.0.113.1", "::ffff:203.0.113.1", true},
		{"203.0.113.1", "203.0.113.2", false},
		{"unknown", "203.0.113.2", false},
	} {
		key := middleware.KeyByClientIP(1)
		require.Equal(t, tc.sameClient,
			key(requestFrom(tc.one)) == key(requestFrom(tc.other)), tc)
		require.Equal(t, tc.one, middleware.ClientIP(requestFrom(tc.one), 1))
	}
}
