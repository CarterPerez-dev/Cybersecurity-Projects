/*
©AngelaMos | 2026
revocation.go

Makes the CRL, the OCSP answer and the staple, good or wrong as the fault needs

RevokedViaCRL and OCSPRevoked keep the certificate that is being served, because
a session from before the fault was opened with that one. When a fault keeps an
answer from the client, nothing is stapled, because a good staple would be an
answer. A wrong OCSP answer is stapled as well, for clients that read only that.

Connects to:
  defect.go - calls all of these for every chain
  issuers.go - has the signer for OCSPWrongSigner
  chain.go - keeps the results
  routes.go - serves the CRL and the OCSP answer
*/

package pki

import (
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

const (
	reasonKeyCompromise = 1

	crlNumber = 1

	wrongSerialOffset = 1

	garbageStaple = "khaos: this is not an OCSP response"

	errCRL     = "%w: minting a CRL: %v"
	errOCSPGen = "%w: minting an OCSP response: %v"
)

func (a *Authority) buildRevocation(
	trap Trap,
	host string,
	now time.Time,
) (*Chain, error) {
	if trap.Kind == RevokedViaCRL || trap.Kind == OCSPRevoked {
		a.mu.RLock()
		if a.armed != nil && (a.trap.Kind == "" || a.trap.Kind == PassThrough ||
			a.trap.Kind == RevokedViaCRL || a.trap.Kind == OCSPRevoked) {
			chain := *a.armed
			a.mu.RUnlock()
			return &chain, nil
		}
		a.mu.RUnlock()
	}

	template, err := a.leaf(host, now, DefaultLeafDays)
	if err != nil {
		return nil, err
	}

	if trap.Kind == NoOCSPServer {
		template.OCSPServer = nil
	}

	return a.assemble(template, a.inter, a.root.cert, StrongBits, true)
}

func (a *Authority) staple(
	trap Trap,
	chain *Chain,
	now time.Time,
) (*Chain, error) {
	switch trap.Kind {
	case StapleGarbage:
		chain.Staple = []byte(garbageStaple)

	case StapleAbsent:
		chain.Staple = nil

	case OCSPTryLater, OCSPUnreachable, CRLUnreachable:
		chain.Staple = nil

	case OCSPRevoked, OCSPStale, OCSPWrongSerial, OCSPWrongSigner,
		OCSPUnknown:
		der, err := a.ocspFor(trap, chain, now)
		if err != nil {
			return nil, err
		}

		chain.Staple = der

	default:
		if a.unstapled {
			chain.Staple = nil

			return chain, nil
		}

		der, err := a.ocspGood(chain, now, now.Add(DefaultWindow))
		if err != nil {
			return nil, err
		}

		chain.Staple = der
	}

	return chain, nil
}

func (a *Authority) CRLFor(
	trap Trap,
	chain *Chain,
	now time.Time,
) ([]byte, error) {
	template := &x509.RevocationList{
		Number:     big.NewInt(crlNumber),
		ThisUpdate: now.Add(-clockSlack),
		NextUpdate: now.Add(DefaultWindow),
	}

	if trap.Kind == StaleCRL {
		window := trap.window()
		template.ThisUpdate = now.Add(-window - DefaultWindow)
		template.NextUpdate = now.Add(-window)
	}

	if trap.Kind == RevokedViaCRL {
		template.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber:   chain.Leaf.SerialNumber,
			RevocationTime: now.Add(-clockSlack),
			ReasonCode:     reasonKeyCompromise,
		}}
	}

	der, err := x509.CreateRevocationList(
		rand.Reader,
		template,
		chain.Issuer,
		chain.issuerKey,
	)
	if err != nil {
		return nil, fmt.Errorf(errCRL, ErrMint, err)
	}

	return der, nil
}

func (a *Authority) ocspFor(
	trap Trap,
	chain *Chain,
	now time.Time,
) ([]byte, error) {
	signer := &pair{cert: chain.Issuer, key: chain.issuerKey}

	template := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: chain.Leaf.SerialNumber,
		ThisUpdate:   now.Add(-clockSlack),
		NextUpdate:   now.Add(DefaultWindow),
	}

	switch trap.Kind {
	case OCSPRevoked:
		template.Status = ocsp.Revoked
		template.RevokedAt = now.Add(-clockSlack)
		template.RevocationReason = reasonKeyCompromise

	case OCSPUnknown:
		template.Status = ocsp.Unknown

	case OCSPStale:
		window := trap.window()
		template.ThisUpdate = now.Add(-window - DefaultWindow)
		template.NextUpdate = now.Add(-window)

	case OCSPWrongSerial:
		template.SerialNumber = new(big.Int).Add(
			chain.Leaf.SerialNumber,
			big.NewInt(wrongSerialOffset),
		)

	case OCSPWrongSigner:
		undelegated, err := a.undelegatedResponder()
		if err != nil {
			return nil, err
		}

		signer = undelegated

	default:
	}

	if signer != nil && signer.cert != chain.Issuer {
		template.Certificate = signer.cert
	}

	der, err := ocsp.CreateResponse(
		chain.Issuer,
		signer.cert,
		template,
		signer.key,
	)
	if err != nil {
		return nil, fmt.Errorf(errOCSPGen, ErrMint, err)
	}

	return der, nil
}

func (a *Authority) ocspGood(
	chain *Chain,
	now, until time.Time,
) ([]byte, error) {
	der, err := ocsp.CreateResponse(
		chain.Issuer,
		chain.Issuer,
		ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: chain.Leaf.SerialNumber,
			ThisUpdate:   now.Add(-clockSlack),
			NextUpdate:   until,
		},
		chain.issuerKey,
	)
	if err != nil {
		return nil, fmt.Errorf(errOCSPGen, ErrMint, err)
	}

	return der, nil
}
