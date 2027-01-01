/*
©AngelaMos | 2026
bind_test.go

Test that the identity provider does not listen where outsiders can reach it

Tests:
  Addresses that stand for every interface are refused, and loopback is not

Connects to:
  provider.go - has Listen(), the code under test
  bindguard.go - has the check behind it
  helpers_test.go - listening() needs loopback to work
*/

package idp

import (
	"errors"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/bindguard"
)

func TestAnExposedBindIsRefused(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:45999", ":45999", "[::]:45999"} {
		provider, err := New(Config{})
		if err != nil {
			t.Fatalf("build a provider: %v", err)
		}

		err = provider.Listen(addr)
		if err == nil {
			bound, _ := provider.Addr()
			_ = provider.Close()
			t.Fatalf(
				"the provider bound %s, which is reachable from outside this host",
				bound,
			)
		}

		if !errors.Is(err, bindguard.ErrUnsafeBind) {
			t.Fatalf("%s: err = %v, want ErrUnsafeBind", addr, err)
		}
	}

	_ = listening(t)
}
