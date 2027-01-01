/*
©AngelaMos | 2026
verify_test.go

Tests for what Go's own verification says about every certificate fault

faultTable() has the type of the error and its reason code for each of them. Go
has one code for a certificate that has expired and one that is not valid yet,
so for those two the table has a few words of the error as well.

Tests:
  Each fault gives the result in the table, for a name and for an address
  GoAccepts() agrees with the table
  Without a fault a client accepts the chain, and its lifetime is within the cap

Connects to:
  defect.go, catalog.go, trap.go - the code under test
  server_test.go - uses the table for real handshakes
  names_test.go, bind_test.go - use authorityFor() and authority_t()
*/

package pki

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

type outcome int

const (
	accepted outcome = iota
	invalid
	hostname
	authority
)

func (o outcome) String() string {
	switch o {
	case accepted:
		return "accepted"
	case invalid:
		return "x509.CertificateInvalidError"
	case hostname:
		return "x509.HostnameError"
	case authority:
		return "x509.UnknownAuthorityError"
	default:
		return "unknown"
	}
}

func classify(err error) (outcome, x509.InvalidReason) {
	if err == nil {
		return accepted, 0
	}

	var bad x509.CertificateInvalidError
	if errors.As(err, &bad) {
		return invalid, bad.Reason
	}

	var wrongName x509.HostnameError
	if errors.As(err, &wrongName) {
		return hostname, 0
	}

	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return authority, 0
	}

	return -1, 0
}

type expectation struct {
	kind   Kind
	want   outcome
	reason x509.InvalidReason
	detail string

	dialAs string
}

func faultTable() []expectation {
	return []expectation{
		{LeafExpired, invalid, x509.Expired, "is after", ""},
		{LeafNotYetValid, invalid, x509.Expired, "is before", ""},
		{IntermediateExpired, invalid, x509.Expired, "is after", ""},

		{WrongSAN, hostname, 0, "", ""},
		{CommonNameOnly, hostname, 0, "", ""},
		{NoIPSAN, hostname, 0, "", loopbackIP},

		{SelfSigned, authority, 0, "", ""},
		{UntrustedCA, authority, 0, "", ""},
		{MissingIntermediate, authority, 0, "", ""},
		{IssuerNotCA, authority, 0, "", ""},
		{
			NameConstraintViolation,
			invalid,
			x509.CANotAuthorizedForThisName,
			"",
			"",
		},
		{PathLengthExceeded, invalid, x509.TooManyIntermediates, "", ""},

		{SHA1Signature, authority, 0, "", ""},

		{EKUClientAuthOnly, invalid, x509.IncompatibleUsage, "", ""},
		{EKUConstrainedIntermediate, invalid, x509.IncompatibleUsage, "", ""},

		{WeakKey, accepted, 0, "", ""},
		{ExcessiveLifetime, accepted, 0, "", ""},
		{KeyUsageWithoutDigitalSignature, accepted, 0, "", ""},

		{RevokedViaCRL, accepted, 0, "", ""},
		{StaleCRL, accepted, 0, "", ""},
		{CRLUnreachable, accepted, 0, "", ""},
		{OCSPRevoked, accepted, 0, "", ""},
		{OCSPUnknown, accepted, 0, "", ""},
		{OCSPTryLater, accepted, 0, "", ""},
		{OCSPUnreachable, accepted, 0, "", ""},
		{OCSPStale, accepted, 0, "", ""},
		{OCSPWrongSerial, accepted, 0, "", ""},
		{OCSPWrongSigner, accepted, 0, "", ""},
		{NoOCSPServer, accepted, 0, "", ""},
		{StapleGarbage, accepted, 0, "", ""},
		{StapleAbsent, accepted, 0, "", ""},

		{CASwap, accepted, 0, "", ""},

		{ClientCertExpired, accepted, 0, "", ""},
		{ClientCertAbsent, accepted, 0, "", ""},
	}
}

const (
	testHost    = "dependency.khaos.invalid"
	testAddress = "172.17.0.1"

	loopbackIP = "127.0.0.1"
)

func authority_t(t *testing.T) *Authority {
	t.Helper()

	return authorityFor(t, testHost)
}

func authorityFor(t *testing.T, host string) *Authority {
	t.Helper()

	a, err := New(Config{Host: host})
	if err != nil {
		t.Fatalf("build an authority: %v", err)
	}

	t.Cleanup(func() { _ = a.Close() })

	return a
}

func verifyAsClient(
	t *testing.T,
	a *Authority,
	chain *Chain,
	host string,
) error {
	t.Helper()

	intermediates, err := chain.PresentedPool()
	if err != nil {
		t.Fatalf("parse the presented chain: %v", err)
	}

	_, verifyErr := chain.Leaf.Verify(x509.VerifyOptions{
		Roots:         a.TrustedPool(),
		Intermediates: intermediates,
		DNSName:       host,
		CurrentTime:   a.Now(),
	})

	return verifyErr
}

func TestEveryTrapProducesTheMeasuredClientOutcome(t *testing.T) {
	table := faultTable()

	if len(table) != len(Kinds()) {
		t.Fatalf(
			"the fault table has %d rows and khaos advertises %d traps; a new trap needs a row",
			len(table),
			len(Kinds()),
		)
	}

	for _, host := range []string{testHost, testAddress} {
		a := authorityFor(t, host)

		for _, row := range table {
			t.Run(host+"/"+string(row.kind), func(t *testing.T) {
				if err := a.Arm(everyKindTrap(row.kind, host)); err != nil {
					t.Fatalf("arm %s: %v", row.kind, err)
				}

				chain, err := a.Served()
				if err != nil {
					t.Fatalf("served chain: %v", err)
				}

				asked := host
				if host == testHost && row.dialAs != "" {
					asked = row.dialAs
				}

				assertOutcome(t, verifyAsClient(t, a, chain, asked), row)
			})
		}
	}
}

func assertOutcome(t *testing.T, err error, row expectation) {
	t.Helper()

	got, reason := classify(err)

	if got != row.want {
		t.Fatalf(
			"%s verified as %s, want %s (err: %v)",
			row.kind,
			got,
			row.want,
			err,
		)
	}

	if row.want == invalid && reason != row.reason {
		t.Fatalf(
			"%s gave InvalidReason %d, want %d; two traps sharing a reason are only distinguishable by it",
			row.kind,
			reason,
			row.reason,
		)
	}

	if row.detail != "" {
		assertDetail(t, err, row)
	}
}

func assertDetail(t *testing.T, err error, row expectation) {
	t.Helper()

	var bad x509.CertificateInvalidError
	if !errors.As(err, &bad) {
		t.Fatalf(
			"%s: expected a CertificateInvalidError, got %v",
			row.kind,
			err,
		)
	}

	if !strings.Contains(bad.Detail, row.detail) {
		t.Fatalf(
			"%s detail is %q, which does not contain %q; expired and not-yet-valid share a reason code and this substring is the only thing separating them",
			row.kind,
			bad.Detail,
			row.detail,
		)
	}
}

func TestGoAcceptsAgreesWithMeasuredVerification(t *testing.T) {
	for _, row := range faultTable() {
		t.Run(string(row.kind), func(t *testing.T) {
			claimed := GoAccepts(row.kind)
			measured := row.want == accepted

			if claimed != measured {
				t.Fatalf(
					"GoAccepts(%s) says %v but verification measured %v; the predicate decides whether an acceptance is a defect or merely the absence of a policy, so a wrong answer here makes khaos accuse a target of something that did not happen",
					row.kind,
					claimed,
					measured,
				)
			}
		})
	}
}

func TestAnUnarmedAuthorityServesAChainAClientAccepts(t *testing.T) {
	for _, host := range []string{testHost, testAddress} {
		t.Run(host, func(t *testing.T) {
			a := authorityFor(t, host)

			if err := a.Disarm(); err != nil {
				t.Fatalf("disarm: %v", err)
			}

			chain, err := a.Served()
			if err != nil {
				t.Fatalf("served chain: %v", err)
			}

			if err := verifyAsClient(t, a, chain, host); err != nil {
				t.Fatalf(
					"the honest chain was refused (%v); every fault in this family is measured against it, so a broken control establishes nothing",
					err,
				)
			}

			if chain.Leaf.NotAfter.Sub(chain.Leaf.NotBefore) >
				time.Duration(LifetimeCapDays)*24*time.Hour {
				t.Fatal(
					"the honest leaf is already over the lifetime cap, so the excessive-lifetime trap has nothing to exceed",
				)
			}
		})
	}
}
