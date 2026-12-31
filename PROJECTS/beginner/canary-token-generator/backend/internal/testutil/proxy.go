/*
©AngelaMos | 2026
proxy.go

Makes a request look as if a reverse proxy had passed it on

The proxy appends the address it has seen to whatever the client has claimed.
It is the only one the backend trusts until the test is over.

Key exports:
  ThroughProxy - Takes the request and the address that the proxy has seen

Connects to:
  realip.go - finds the visitor in the headers
  registry_test.go - checks what every generator stores about a visitor
  integration_test.go (event), e2e_test.go (server) - send their hits this way
*/

package testutil

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

func ThroughProxy(t *testing.T, r *http.Request, visitor string) {
	t.Helper()
	const proxy, claimed = "172.20.0.5", "198.51.100.66"
	require.NoError(t, middleware.SetTrustedProxyCIDRs([]string{proxy + "/32"}))
	t.Cleanup(middleware.ClearTrustedProxyCIDRs)
	r.RemoteAddr = proxy + ":40000"
	r.Header.Set("X-Forwarded-For", claimed+", "+visitor)
}
