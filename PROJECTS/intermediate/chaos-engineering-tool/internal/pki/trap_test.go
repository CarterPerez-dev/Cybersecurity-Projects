/*
©AngelaMos | 2026
trap_test.go

Tests for the smallest and the largest key that WeakKey can have

crypto/rsa decides about the smallest one. One test asks it, so a change in Go
shows up here and not in the middle of a run.

Tests:
  Keys below 1024 bits and from 2048 bits on are refused, with both limits
  crypto/rsa generates a key of 1024 bits, and none that is one bit smaller

Connects to:
  trap.go, catalog.go - have Validate() and the limits
*/

package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestWeakKeyRefusesASizeCryptoRSAWillNotGenerate(t *testing.T) {
	cases := []struct {
		bits   int
		accept bool
	}{
		{0, false},
		{512, false},
		{MinimumBits - 1, false},
		{MinimumBits, true},
		{DefaultWeakBits, true},
		{StrongBits - 1, true},
		{StrongBits, false},
		{StrongBits * 2, false},
	}

	for _, c := range cases {
		t.Run(strconv.Itoa(c.bits), func(t *testing.T) {
			err := Trap{
				Kind: WeakKey,
				Bits: c.bits,
				Host: DefaultHost,
			}.Validate()

			if c.accept && err != nil {
				t.Fatalf("%d bits was refused: %v", c.bits, err)
			}

			if !c.accept {
				if err == nil {
					t.Fatalf("%d bits was accepted", c.bits)
				}

				if !errors.Is(err, ErrInvalidTrap) {
					t.Fatalf(
						"%d bits refused without ErrInvalidTrap: %v",
						c.bits,
						err,
					)
				}
			}
		})
	}
}

func TestValidateAgreesWithCryptoRSAAboutTheFloor(t *testing.T) {
	generates := func(bits int) bool {
		_, err := rsa.GenerateKey(rand.Reader, bits)

		return err == nil
	}

	if !generates(MinimumBits) {
		t.Fatalf(
			"MinimumBits=%d is above crypto/rsa's floor, so the weakest "+
				"key khaos advertises cannot be served",
			MinimumBits,
		)
	}

	if generates(MinimumBits - 1) {
		t.Fatalf(
			"crypto/rsa generates %d bits, so MinimumBits=%d refuses a "+
				"size khaos could actually serve",
			MinimumBits-1,
			MinimumBits,
		)
	}

	accepted := Trap{
		Kind: WeakKey,
		Bits: MinimumBits,
		Host: DefaultHost,
	}.Validate()
	if accepted != nil {
		t.Fatalf("Validate refuses the floor it defines: %v", accepted)
	}
}

func TestWeakKeyRefusalNamesBothBounds(t *testing.T) {
	err := Trap{Kind: WeakKey, Bits: 512, Host: DefaultHost}.Validate()
	if err == nil {
		t.Fatal("512 bits was accepted")
	}

	message := err.Error()

	for _, want := range []string{
		strconv.Itoa(MinimumBits),
		strconv.Itoa(StrongBits),
		"512",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("refusal does not name %q: %s", want, message)
		}
	}
}
