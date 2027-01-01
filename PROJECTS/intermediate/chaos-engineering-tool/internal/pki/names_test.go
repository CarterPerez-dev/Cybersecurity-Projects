/*
©AngelaMos | 2026
names_test.go

Tests for certificates with a wrong name, only a CommonName, or no address

A client that still reads the CommonName does so only if there is no SAN
extension. A single entry is enough to hide such a client, so the whole
extension has to be gone.

Tests:
  CommonNameOnly has no SAN extension, and is not confirmed while there is one
  The faults in a name also work for a target that dials an address
  NoIPSAN leaves a DNS name in the certificate, and no address

Connects to:
  defect.go, issuers.go, observe.go - the code under test
  verify_test.go, observe_test.go - have authorityFor() and everyKindTrap()
*/

package pki

import (
	"slices"
	"testing"
)

func TestALeafThatNamesItsHostInTheCommonNameAloneHasNoSANExtension(
	t *testing.T,
) {
	for _, host := range []string{testHost, testAddress} {
		t.Run(host, func(t *testing.T) {
			a := authorityFor(t, host)
			if err := a.Arm(everyKindTrap(CommonNameOnly, host)); err != nil {
				t.Fatal(err)
			}

			chain, err := a.Served()
			if err != nil {
				t.Fatal(err)
			}
			for _, extension := range chain.Leaf.Extensions {
				if extension.Id.String() == "2.5.29.17" {
					t.Fatalf(
						"the leaf has a subjectAltName extension that names %v %v",
						chain.Leaf.DNSNames,
						chain.Leaf.IPAddresses,
					)
				}
			}
			if chain.Leaf.Subject.CommonName != host {
				t.Fatalf("CommonName = %q", chain.Leaf.Subject.CommonName)
			}

			seen, confirmed, err := a.Observe(t.Context(), CommonNameOnly)
			if err != nil || !confirmed {
				t.Fatalf("confirmed = %v (%s), err = %v", confirmed, seen, err)
			}
		})
	}
}

func TestACommonNameAloneIsNotConfirmedWhileThereIsASANExtension(
	t *testing.T,
) {
	a := authority_t(t)
	if err := a.Arm(everyKindTrap(CommonNameOnly, testHost)); err != nil {
		t.Fatal(err)
	}

	template, err := a.leaf(testHost, a.clock(), DefaultLeafDays)
	if err != nil {
		t.Fatal(err)
	}
	template.DNSNames = nil
	if len(template.IPAddresses) == 0 {
		t.Fatal("the leaf names no address, so nothing is left to notice")
	}

	chain, err := a.assemble(template, a.inter, a.root.cert, StrongBits, true)
	if err != nil {
		t.Fatal(err)
	}
	a.armed = chain

	if seen, confirmed, err := a.Observe(
		t.Context(), CommonNameOnly,
	); err != nil || confirmed {
		t.Fatalf(
			"the leaf still has a SAN extension that names %v, and khaos confirms that %s (err = %v)",
			chain.Leaf.IPAddresses,
			seen,
			err,
		)
	}
}

func TestAFaultInWhatACertificateNamesIsConfirmedForAnAddress(t *testing.T) {
	for _, kind := range []Kind{
		WrongSAN, CommonNameOnly, NoIPSAN, NameConstraintViolation,
	} {
		t.Run(string(kind), func(t *testing.T) {
			a := authorityFor(t, testAddress)
			if err := a.Disarm(); err != nil {
				t.Fatal(err)
			}

			a.Inert(true)
			if err := a.Arm(everyKindTrap(kind, testAddress)); err != nil {
				t.Fatal(err)
			}
			if seen, confirmed, err := a.Observe(
				t.Context(), kind,
			); err != nil || confirmed {
				t.Fatalf(
					"nothing was armed, confirmed = %v (%s), err = %v",
					confirmed, seen, err,
				)
			}

			a.Inert(false)
			if err := a.Arm(everyKindTrap(kind, testAddress)); err != nil {
				t.Fatal(err)
			}
			if seen, confirmed, err := a.Observe(
				t.Context(), kind,
			); err != nil || !confirmed {
				t.Fatalf("confirmed = %v (%s), err = %v", confirmed, seen, err)
			}
		})
	}
}

func TestALeafWithoutAnIPSANStillNamesSomething(t *testing.T) {
	for _, host := range []string{testHost, testAddress} {
		t.Run(host, func(t *testing.T) {
			a := authorityFor(t, host)
			if err := a.Arm(everyKindTrap(NoIPSAN, host)); err != nil {
				t.Fatal(err)
			}
			chain, err := a.Served()
			if err != nil {
				t.Fatal(err)
			}

			if len(chain.Leaf.IPAddresses) != 0 ||
				!slices.Equal(chain.Leaf.DNSNames, []string{DefaultHost}) {
				t.Fatalf(
					"the leaf names %v %v, want %s and no address",
					chain.Leaf.DNSNames, chain.Leaf.IPAddresses, DefaultHost,
				)
			}
		})
	}
}
