/*
©AngelaMos | 2026
mutual.go

The client certificate for mutual TLS, which can be expired or missing

khaos is the CA for both sides here. /identity hands out the certificate with
its private key over plain HTTP, to everybody who can reach it. That is only
fine because no server but khaos's own accepts it, so never sign it with a real
CA.

Key exports:
  RouteIdentity - Where a target gets its certificate and its key
  ClientIdentity, RequiresMutualTLS - What is handed out, and if it is needed

Connects to:
  authority.go - calls mintClientIdentity() whenever the chain changes
  server.go - asks for the certificate in the handshake
  routes.go, observe.go - call serveIdentity() and observeMutual()
  tlsgateway.go - gets the certificate for every request
*/

package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"time"
)

const (
	RouteIdentity = "/identity"

	nameClient = "khaos range client"

	blockCertificate = "CERTIFICATE"
	blockKey         = "RSA PRIVATE KEY"

	mimePEM = "application/x-pem-file"
)

func (a *Authority) RequiresMutualTLS() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.mutual
}

func (a *Authority) ClientIdentity() (*pair, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.clientID, a.clientID != nil
}

func (a *Authority) mintClientIdentity(
	trap Trap,
	now time.Time,
) (*pair, error) {
	if trap.Kind == ClientCertAbsent {
		return nil, nil
	}

	number, err := serial()
	if err != nil {
		return nil, err
	}

	from := now.Add(-clockSlack)
	until := now.AddDate(0, 0, DefaultLeafDays)

	if trap.Kind == ClientCertExpired {
		window := trap.window()
		from = now.Add(-window - DefaultWindow)
		until = now.Add(-window)
	}

	template := &x509.Certificate{
		SerialNumber: number,
		Subject:      pkix.Name{CommonName: nameClient},
		NotBefore:    from,
		NotAfter:     until,
		KeyUsage:     x509.KeyUsageDigitalSignature,

		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	key, err := newKey(StrongBits)
	if err != nil {
		return nil, err
	}

	return issue(template, a.inter, key)
}

func (a *Authority) serveIdentity(w http.ResponseWriter, _ *http.Request) {
	identity, issuing := a.ClientIdentity()
	if !issuing {
		w.WriteHeader(http.StatusNotFound)

		return
	}

	w.Header().Set(headerType, mimePEM)
	w.WriteHeader(http.StatusOK)

	_ = pem.Encode(w, &pem.Block{
		Type:  blockCertificate,
		Bytes: identity.der,
	})

	_ = pem.Encode(w, &pem.Block{
		Type:  blockKey,
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKeyOf(identity)),
	})
}

func (a *Authority) observeMutual(trap Trap) (string, bool, error) {
	if !a.RequiresMutualTLS() {
		return "", false, nil
	}

	identity, issuing := a.ClientIdentity()

	if trap.Kind == ClientCertAbsent {
		if issuing {
			return "", false, nil
		}

		return observedNoIdentity, true, nil
	}

	if !issuing {
		return "", false, nil
	}

	now := a.clock()
	if !identity.cert.NotAfter.Before(now) {
		return "", false, nil
	}

	return sprintf(
		observedClientExpired,
		now.Sub(identity.cert.NotAfter).Round(time.Second),
	), true, nil
}
