/*
©AngelaMos | 2026
tlstier_test.go

Tests for the defaults of --cert-window, --cert-bits and --cert-days

The authority has a default of its own for a fault without a magnitude, and both
have to be the same. The window is spelled out as "24h" in tlstier.go, because
the help would show a Duration as 24h0m0s.

Tests:
  The authority accepts a fault with the default bits or days
  The default window is the one that the authority falls back to

Connects to:
  tlstier.go - has the three parameters
  catalog.go (pki), trap.go (pki) - have the constants, and Validate()
*/

package experiment

import (
	"strconv"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/pki"
)

func TestCertDefaultsSurviveTheAuthoritysOwnValidation(t *testing.T) {
	cases := []struct {
		param Param
		trap  pki.Trap
	}{
		{
			param: certBitsParam,
			trap:  pki.Trap{Kind: pki.WeakKey, Host: pki.DefaultHost},
		},
		{
			param: certDaysParam,
			trap: pki.Trap{
				Kind: pki.ExcessiveLifetime,
				Host: pki.DefaultHost,
			},
		},
	}

	for _, c := range cases {
		t.Run(c.param.Name, func(t *testing.T) {
			magnitude, err := strconv.Atoi(c.param.Default)
			if err != nil {
				t.Fatalf(
					"%s default %q is not a number: %v",
					c.param.Name,
					c.param.Default,
					err,
				)
			}

			trap := c.trap
			switch trap.Kind {
			case pki.WeakKey:
				trap.Bits = magnitude
			case pki.ExcessiveLifetime:
				trap.Days = magnitude
			default:
				t.Fatalf("no magnitude field for %s", trap.Kind)
			}

			if err := trap.Validate(); err != nil {
				t.Fatalf(
					"the advertised default for %s cannot be armed: %v",
					c.param.Name,
					err,
				)
			}
		})
	}
}

func TestCertWindowDefaultMatchesTheAuthoritysFallback(t *testing.T) {
	parsed, err := time.ParseDuration(certWindowParam.Default)
	if err != nil {
		t.Fatalf(
			"cert-window default %q does not parse: %v",
			certWindowParam.Default,
			err,
		)
	}

	if parsed != pki.DefaultWindow {
		t.Fatalf(
			"cert-window advertises %s where the authority falls back to %s",
			parsed,
			pki.DefaultWindow,
		)
	}

	trap := pki.Trap{
		Kind:   pki.LeafExpired,
		Host:   pki.DefaultHost,
		Window: parsed,
	}

	if err := trap.Validate(); err != nil {
		t.Fatalf("the advertised cert-window cannot be armed: %v", err)
	}
}
