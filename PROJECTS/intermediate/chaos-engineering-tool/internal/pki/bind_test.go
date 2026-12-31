/*
©AngelaMos | 2026
bind_test.go

Test that neither listener of the authority opens a port to the outside

Tests:
  TestBothListenersRefuseAnExposedBind - A wildcard is refused, loopback is not

Connects to:
  server.go - has Listen() and ListenTLS()
  bindguard.go - decides about the address
  server_test.go, verify_test.go - have listening() and authority_t()
*/

package pki

import (
	"errors"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/bindguard"
)

func TestBothListenersRefuseAnExposedBind(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:45999", ":45999", "[::]:45999"} {
		t.Run(addr, func(t *testing.T) {
			revocation := authority_t(t)

			err := revocation.Listen(addr)
			if err == nil {
				_ = revocation.Close()
				t.Fatalf(
					"the revocation endpoint bound %s, which is reachable from outside this host",
					addr,
				)
			}

			if !errors.Is(err, bindguard.ErrUnsafeBind) {
				t.Fatalf("Listen(%q) = %v, want ErrUnsafeBind", addr, err)
			}

			dependency := authority_t(t)

			err = dependency.ListenTLS(addr)
			if err == nil {
				_ = dependency.Close()
				t.Fatalf(
					"the dependency endpoint bound %s, which is reachable from outside this host",
					addr,
				)
			}

			if !errors.Is(err, bindguard.ErrUnsafeBind) {
				t.Fatalf("ListenTLS(%q) = %v, want ErrUnsafeBind", addr, err)
			}
		})
	}

	_ = listening(t)
}
