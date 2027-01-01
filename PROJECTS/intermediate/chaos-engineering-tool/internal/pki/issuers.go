/*
©AngelaMos | 2026
issuers.go

The CAs that are wrong themselves, each of them minted when its fault is armed

constrainedCA may only sign for one domain and one block of addresses, and no
target is in either. It needs both, because a limit on names does not hold for
an address. issuerThatIsNotACA still signs the CRL of its leaf, for which Go
wants CRLSign and a SubjectKeyId. undelegatedResponder signs OCSP answers
although no CA has allowed it to.

Connects to:
  authority.go - has mintCA(), which makes each of them
  defect.go - puts the leaf below one of them
  revocation.go - signs with undelegatedResponder() for OCSPWrongSigner
*/

package pki

import (
	"crypto/x509"
	"net"
)

const cappedPathLen = 0

var constrainedRange = &net.IPNet{
	IP:   net.IPv4(192, 0, 2, 0).To4(),
	Mask: net.CIDRMask(24, 32),
}

func (a *Authority) constrainedCA() (*pair, error) {
	return a.mintCA(nameConstrained, a.root, func(ca *x509.Certificate) {
		ca.PermittedDNSDomains = []string{constrainedDomain}
		ca.PermittedDNSDomainsCritical = true
		ca.PermittedIPRanges = []*net.IPNet{constrainedRange}
	})
}

func (a *Authority) clientAuthOnlyCA() (*pair, error) {
	return a.mintCA(nameEKULimited, a.root, func(ca *x509.Certificate) {
		ca.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
}

func (a *Authority) issuerThatIsNotACA() (*pair, error) {
	return a.mintCA(nameNotACA, a.root, func(issuer *x509.Certificate) {
		issuer.IsCA = false

		issuer.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign

		issuer.SubjectKeyId = []byte(nameNotACA)
	})
}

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

func (a *Authority) undelegatedResponder() (*pair, error) {
	return a.mintCA(nameUndelegated, nil, func(responder *x509.Certificate) {
		responder.IsCA = false
		responder.ExtKeyUsage = []x509.ExtKeyUsage{
			x509.ExtKeyUsageOCSPSigning,
		}
	})
}
