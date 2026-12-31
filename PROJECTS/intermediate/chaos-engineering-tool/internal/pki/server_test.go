/*
©AngelaMos | 2026
server_test.go

Tests for the authority over real connections

verify_test.go checks each chain without a server. Here a client connects, and
asks for the CRL and the OCSP answer.

Tests:
  A handshake ends as Go's verification does, for every fault but NoIPSAN
  A certificate that the client refuses puts nothing on stderr
  While the CRL or the OCSP route is closed, /healthz still answers
  The CRL lists the leaf, and the responder takes a request in the URL
  Listen keeps a base that was set before

Connects to:
  server.go, routes.go - the code under test
  verify_test.go - has the table of faults and authority_t()
*/

package pki

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

const (
	loopbackAny  = "127.0.0.1:0"
	probeTimeout = 5 * time.Second
)

func listening(t *testing.T) *Authority {
	t.Helper()

	a := authority_t(t)

	if err := a.Listen(loopbackAny); err != nil {
		t.Fatalf("bind the revocation endpoints: %v", err)
	}

	if err := a.ListenTLS(loopbackAny); err != nil {
		t.Fatalf("bind the dependency: %v", err)
	}

	if err := a.Disarm(); err != nil {
		t.Fatalf("mint the honest chain: %v", err)
	}

	return a
}

func dial(t *testing.T, a *Authority) error {
	t.Helper()

	addr, err := a.TLSAddr()
	if err != nil {
		t.Fatalf("dependency address: %v", err)
	}

	conn, dialErr := tls.DialWithDialer(
		&net.Dialer{Timeout: probeTimeout},
		network,
		addr,
		&tls.Config{
			RootCAs:    a.TrustedPool(),
			ServerName: a.Host(),
			MinVersion: tls.VersionTLS12,
		},
	)
	if dialErr != nil {
		return dialErr
	}

	defer func() { _ = conn.Close() }()

	return nil
}

func TestAHandshakeSucceedsAgainstAnUnarmedAuthority(t *testing.T) {
	a := listening(t)

	if err := dial(t, a); err != nil {
		t.Fatalf(
			"the honest chain was refused over a real handshake (%v); every TLS fault is measured against this",
			err,
		)
	}
}

type transcript struct {
	mu   sync.Mutex
	said strings.Builder
}

func (l *transcript) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.said.Write(line)
}

func (l *transcript) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.said.String()
}

func TestARefusedCertificateIsNotReportedAsAnError(t *testing.T) {
	const requests = 20

	stderr := &transcript{}
	log.SetOutput(stderr)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	a := listening(t)
	if err := a.Arm(everyKindTrap(LeafExpired, a.Host())); err != nil {
		t.Fatal(err)
	}
	for range requests {
		if err := dial(t, a); err == nil {
			t.Fatal("an expired certificate was accepted")
		}
	}

	if said := stderr.String(); said != "" {
		t.Fatalf(
			"%d refusals put this on the operator's terminal:\n%s",
			requests, said,
		)
	}
}

func TestTheServedChainFailsAHandshakeWhenGoRefusesIt(t *testing.T) {
	for _, row := range faultTable() {
		if row.want == accepted {
			continue
		}

		if row.dialAs != "" {
			continue
		}

		t.Run(string(row.kind), func(t *testing.T) {
			t.Parallel()

			a := listening(t)

			if err := a.Arm(Trap{
				Kind:   row.kind,
				Host:   a.Host(),
				Window: DefaultWindow,
				Bits:   DefaultWeakBits,
				Days:   DefaultExcessiveDays,
			}); err != nil {
				t.Fatalf("arm %s: %v", row.kind, err)
			}

			if err := dial(t, a); err == nil {
				t.Fatalf(
					"%s completed a handshake, but crypto/x509 refuses this chain; the fault is inert over the wire",
					row.kind,
				)
			}
		})
	}
}

func TestTheServedChainCompletesAHandshakeWhenGoAcceptsIt(t *testing.T) {
	for _, row := range faultTable() {
		if row.want != accepted {
			continue
		}

		t.Run(string(row.kind), func(t *testing.T) {
			t.Parallel()

			a := listening(t)

			if err := a.Arm(Trap{
				Kind:   row.kind,
				Host:   a.Host(),
				Window: DefaultWindow,
				Bits:   DefaultWeakBits,
				Days:   DefaultExcessiveDays,
			}); err != nil {
				t.Fatalf("arm %s: %v", row.kind, err)
			}

			if err := dial(t, a); err != nil {
				t.Fatalf(
					"%s failed a handshake (%v), but crypto/x509 accepts this chain; the experiment would report a refusal khaos caused",
					row.kind,
					err,
				)
			}
		})
	}
}

func TestAnUnreachableEndpointLeavesHealthServing(t *testing.T) {
	cases := []struct {
		kind  Kind
		route string
	}{
		{CRLUnreachable, RouteCRL},
		{OCSPUnreachable, RouteOCSP},
	}

	for _, each := range cases {
		t.Run(string(each.kind), func(t *testing.T) {
			a := listening(t)

			base, err := a.Addr()
			if err != nil {
				t.Fatalf("revocation address: %v", err)
			}

			root := schemeHTTP + base

			if status, err := get(root + each.route); err != nil ||
				status != http.StatusOK {
				t.Fatalf(
					"%s is not reachable before the trap is armed (status %d, err %v), so its refusal afterwards would prove nothing",
					each.route,
					status,
					err,
				)
			}

			if err := a.Arm(Trap{
				Kind: each.kind,
				Host: a.Host(),
			}); err != nil {
				t.Fatalf("arm %s: %v", each.kind, err)
			}

			if _, err := get(root + each.route); err == nil {
				t.Fatalf(
					"%s still answered after %s was armed; the fault is inert",
					each.route,
					each.kind,
				)
			}

			status, err := get(root + RouteHealth)
			if err != nil || status != http.StatusOK {
				t.Fatalf(
					"the health route died with %s (status %d, err %v); khaos cannot then show it broke ONE endpoint rather than falling over",
					each.kind,
					status,
					err,
				)
			}
		})
	}
}

func TestTheServedCRLRevokesTheServedLeaf(t *testing.T) {
	a := listening(t)

	if err := a.Arm(Trap{
		Kind: RevokedViaCRL,
		Host: a.Host(),
	}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	chain, err := a.Served()
	if err != nil {
		t.Fatalf("served chain: %v", err)
	}

	base, err := a.Addr()
	if err != nil {
		t.Fatalf("revocation address: %v", err)
	}

	der, err := fetch(schemeHTTP + base + RouteCRL)
	if err != nil {
		t.Fatalf("fetch the CRL: %v", err)
	}

	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse the CRL: %v", err)
	}

	if err := list.CheckSignatureFrom(chain.Issuer); err != nil {
		t.Fatalf(
			"the served CRL is not signed by the leaf's own issuer (%v); a client that checks the signature would discard it and read as fail-closed for the wrong reason",
			err,
		)
	}

	if !revokes(list, chain.Leaf.SerialNumber.String()) {
		t.Fatalf(
			"the served CRL does not list serial %s; khaos would be claiming a revocation it never published",
			chain.Leaf.SerialNumber,
		)
	}

	if !list.NextUpdate.After(a.Now()) {
		t.Fatalf(
			"the CRL for %s is already stale (NextUpdate %s); that is the StaleCRL fault, and these two have to stay distinguishable",
			RevokedViaCRL,
			list.NextUpdate,
		)
	}
}

func TestTheResponderAnswersARequestMadeInTheURL(t *testing.T) {
	a := listening(t)
	base, err := a.Addr()
	if err != nil {
		t.Fatalf("revocation address: %v", err)
	}

	hash := bytes.Repeat([]byte{0xff}, crypto.SHA1.Size())
	der, err := (&ocsp.Request{
		HashAlgorithm:  crypto.SHA1,
		IssuerNameHash: hash,
		IssuerKeyHash:  hash,
		SerialNumber:   big.NewInt(1),
	}).Marshal()
	if err != nil {
		t.Fatalf("marshal the request: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(der)
	if !strings.Contains(encoded, "//") {
		t.Fatalf("%s holds no //, so it says nothing about one", encoded)
	}

	client := &http.Client{
		Timeout: probeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for name, each := range map[string]struct {
		path string
		kind Kind
		want int
	}{
		"escaped, about a good certificate": {
			url.PathEscape(encoded), PassThrough, ocsp.Good,
		},
		"unescaped, about a good certificate": {
			encoded, PassThrough, ocsp.Good,
		},
		"unescaped, about a revoked one": {
			encoded, OCSPRevoked, ocsp.Revoked,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := a.Arm(Trap{
				Kind: each.kind, Host: a.Host(),
			}); err != nil {
				t.Fatalf("arm: %v", err)
			}
			chain, err := a.Served()
			if err != nil {
				t.Fatalf("served chain: %v", err)
			}

			answer, err := client.Get(
				schemeHTTP + base + RouteOCSP + "/" + each.path,
			)
			if err != nil {
				t.Fatalf("ask the responder: %v", err)
			}
			defer func() { _ = answer.Body.Close() }()
			body, err := io.ReadAll(answer.Body)
			if err != nil {
				t.Fatalf("read the answer: %v", err)
			}

			response, err := ocsp.ParseResponse(body, chain.Issuer)
			if err != nil || response.Status != each.want {
				t.Fatalf("%s: %+v, %v", answer.Status, response, err)
			}
			if asked := a.OCSPQueries(); asked != 1 {
				t.Fatalf("%d queries were counted, want 1", asked)
			}
		})
	}
}

func revokes(list *x509.RevocationList, serial string) bool {
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.String() == serial {
			return true
		}
	}

	return false
}

func get(url string) (int, error) {
	client := &http.Client{Timeout: probeTimeout}

	response, err := client.Get(url)
	if err != nil {
		return 0, err
	}

	defer func() { _ = response.Body.Close() }()

	_, _ = io.Copy(io.Discard, response.Body)

	return response.StatusCode, nil
}

func fetch(url string) ([]byte, error) {
	client := &http.Client{Timeout: probeTimeout}

	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, errors.New(
			"revocation endpoint answered " + response.Status,
		)
	}

	return io.ReadAll(response.Body)
}

func TestListenDoesNotOverwriteAPinnedBase(t *testing.T) {
	const pinned = "http://host.docker.internal:48123"

	a := authority_t(t)

	a.SetBase(pinned)

	if err := a.Listen(loopbackAny); err != nil {
		t.Fatalf("listen: %v", err)
	}

	if got := a.Base(); got != pinned {
		t.Fatalf(
			"Listen replaced the pinned base with %q; the target addresses khaos by a name khaos cannot see from its own listener, so every revocation fetch would fail for a reason unrelated to the trap",
			got,
		)
	}

	if err := a.Disarm(); err != nil {
		t.Fatalf("disarm: %v", err)
	}

	chain, err := a.Served()
	if err != nil {
		t.Fatalf("served chain: %v", err)
	}

	if len(chain.Leaf.CRLDistributionPoints) == 0 {
		t.Fatal("the honest leaf names no CRL distribution point")
	}

	if !strings.HasPrefix(chain.Leaf.CRLDistributionPoints[0], pinned) {
		t.Fatalf(
			"the leaf points at %q, not the pinned base; a target following it would reach nowhere",
			chain.Leaf.CRLDistributionPoints[0],
		)
	}
}
