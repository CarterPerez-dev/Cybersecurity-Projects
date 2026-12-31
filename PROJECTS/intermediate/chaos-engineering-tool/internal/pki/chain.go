/*
©AngelaMos | 2026
chain.go

A certificate chain, and everything that the authority serves along with it

Issuer signed the leaf and signs its CRL. presented has what the handshake
carries besides the leaf, because MissingIntermediate leaves the issuer out
there. The CRL and the OCSP answer are made before anybody asks for them. crlOut
and ocspOut say that such a request gets a closed connection and no answer.

Key exports:
  Chain - The leaf, its issuer, the root and the staple
  TLS, CRL, OCSP - What the two servers hand out

Connects to:
  defect.go, revocation.go - fill it
  server.go, routes.go - serve it
  observe.go, observe_revocation.go - look for the fault in it
*/

package pki

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
)

type Chain struct {
	Leaf    *x509.Certificate
	leafDER []byte
	leafKey crypto.Signer

	presented [][]byte

	Issuer    *x509.Certificate
	issuerKey crypto.Signer

	Root *x509.Certificate

	Staple []byte

	crl  []byte
	ocsp []byte

	crlOut  bool
	ocspOut bool
}

func (c *Chain) CRL() ([]byte, bool) {
	return c.crl, !c.crlOut
}

func (c *Chain) OCSP() ([]byte, bool) {
	return c.ocsp, !c.ocspOut
}

func (c *Chain) TLS() tls.Certificate {
	certificate := tls.Certificate{
		Certificate: append([][]byte{c.leafDER}, c.presented...),
		PrivateKey:  c.leafKey,
		Leaf:        c.Leaf,
	}

	if len(c.Staple) > 0 {
		certificate.OCSPStaple = c.Staple
	}

	return certificate
}

func (c *Chain) RootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if c.Root != nil {
		pool.AddCert(c.Root)
	}
	return pool
}

func (c *Chain) Presented() int {
	return len(c.presented)
}

func (c *Chain) PresentedPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	for _, der := range c.presented {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}

		pool.AddCert(cert)
	}

	return pool, nil
}
