// ©AngelaMos | 2026
// issuers.go

package pki

import (
	"crypto/x509"
	"net"
)

// What a CA that may only sign leaves declares, and the CA below it breaks.
const cappedPathLen = 0

// constrainedRange is TEST-NET-1 of RFC 5737, where no target can be.
var constrainedRange = &net.IPNet{
	IP:   net.IPv4(192, 0, 2, 0).To4(),
	Mask: net.CIDRMask(24, 32),
}

// A constraint on names says nothing about addresses, so this CA needs one of
// each to be constrained against whatever the target dials.
func (a *Authority) constrainedCA() (*pair, error) {
	return a.mintCA(nameConstrained, a.root, func(ca *x509.Certificate) {
		ca.PermittedDNSDomains = []string{constrainedDomain}
		ca.PermittedDNSDomainsCritical = true
		ca.PermittedIPRanges = []*net.IPNet{constrainedRange}
	})
}

// Go checks EKU NESTED DOWN THE CHAIN, so a blameless serverAuth leaf under
// this client-auth-only CA is refused with Reason 4.
func (a *Authority) clientAuthOnlyCA() (*pair, error) {
	return a.mintCA(nameEKULimited, a.root, func(ca *x509.Certificate) {
		ca.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
}

// Reported as UnknownAuthorityError wrapping ConstraintViolationError.
func (a *Authority) issuerThatIsNotACA() (*pair, error) {
	return a.mintCA(nameNotACA, a.root, func(issuer *x509.Certificate) {
		issuer.IsCA = false

		// CRLSign despite IsCA false: it still signs its own leaf's CRL.
		issuer.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign

		// Set BY HAND: Go computes a SubjectKeyId only while creating a CA, and
		// CreateRevocationList refuses an issuer without one.
		issuer.SubjectKeyId = []byte(nameNotACA)
	})
}

// One CA below a pathLen-0 CA, so a leaf under the lower one trips Reason 3.
func (a *Authority) cappedCAs() (capped, below *pair, err error) {
	capped, err = a.mintCA(nameInter, a.root, func(ca *x509.Certificate) {
		ca.MaxPathLen = cappedPathLen
		ca.MaxPathLenZero = true
	})
	if err != nil {
		return nil, nil, err
	}

	below, err = a.mintCA(nameDeepInter, capped)

	return capped, below, err
}

// The one OCSP signer khaos holds: a certificate the CA never issued. Honest
// responses are signed by the chain's own issuer instead, which is the only
// arrangement every chain this authority serves is consistent with.
func (a *Authority) undelegatedResponder() (*pair, error) {
	return a.mintCA(nameUndelegated, nil, func(responder *x509.Certificate) {
		responder.IsCA = false
		responder.ExtKeyUsage = []x509.ExtKeyUsage{
			x509.ExtKeyUsageOCSPSigning,
		}
	})
}
