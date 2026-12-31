/*
©AngelaMos | 2026
headers_test.go

Test for the header that pins HTTPS

Tests:
  Only production sends it, for a year and without the subdomains

Connects to:
  headers.go - SecurityHeaders() is under test
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

func TestSecurityHeaders_PinHTTPSForThisHostInProductionOnly(t *testing.T) {
	for isProduction, want := range map[bool]string{
		true: "max-age=31536000", false: "",
	} {
		w := httptest.NewRecorder()
		middleware.SecurityHeaders(isProduction)(http.NotFoundHandler()).
			ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, want, w.Header().Get("Strict-Transport-Security"))
	}
}
