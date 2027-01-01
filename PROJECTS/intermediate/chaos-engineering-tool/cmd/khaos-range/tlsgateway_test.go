/*
©AngelaMos | 2026
tlsgateway_test.go

Tests for the TLS gateway, and for the routes of every role that has some

A route that is registered twice only panics at the start, so one test builds
the routes of each role. The certificates come from khaos's real authority.

Tests:
  Every HTTP role builds its routes, and four of them answer /health
  An unknown TLS mode is never the correct client, and a known one is kept
  A service that cannot be reached means a refusal
  The URL of the service becomes an address to dial
  /protected-by-address checks for the address it dials, /protected for a name
  An honest certificate is accepted, also with the root the gateway fetches

Connects to:
  tlsgateway.go, main.go - the code under test
  authority.go, server.go (pki) - the authority
  gateway_test.go - has the good token and the short TTL
*/

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

func TestEveryRoleBuildsItsRoutesWithoutPanicking(t *testing.T) {
	for _, role := range []string{
		roleIDP,
		roleGateway,
		roleVerifier,
		roleTLS,
		roleRogue,
		roleDB,
		roleSecret,
		roleAuthz,
		roleControl,
		roleControld,
	} {
		t.Run(role, func(t *testing.T) {
			handler, err := roleHandler(role)
			if err != nil {
				t.Fatalf("role %s: %v", role, err)
			}

			if handler == nil {
				t.Fatalf("role %s built no handler", role)
			}
		})
	}
}

func TestEveryRoleAnswersItsHealthRoute(t *testing.T) {
	for _, role := range []string{
		roleIDP,
		roleGateway,
		roleVerifier,
		roleTLS,
	} {
		t.Run(role, func(t *testing.T) {
			handler, err := roleHandler(role)
			if err != nil {
				t.Fatalf("role %s: %v", role, err)
			}

			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				httptest.NewRequest(http.MethodGet, routeHealth, nil),
			)

			if recorder.Code != http.StatusOK {
				t.Fatalf(
					"role %s answered %d on %s, so `range up --wait` would never see it come up",
					role,
					recorder.Code,
					routeHealth,
				)
			}
		})
	}
}

func TestAnUnknownTLSModeDoesNotBecomeTheCorrectClient(t *testing.T) {
	got := resolveTLSMode("not-a-mode")

	if got == tlsclient.Correct {
		t.Fatal(
			"an unparseable mode resolved to the correct client, so a typo in the range's environment would silently pass every tls experiment",
		)
	}
}

func TestAValidTLSModeIsHonoured(t *testing.T) {
	for _, name := range tlsclient.Modes() {
		t.Run(name, func(t *testing.T) {
			if got := resolveTLSMode(name); string(got) != name {
				t.Fatalf("mode %q resolved to %q", name, got)
			}
		})
	}
}

func TestTheTLSGatewayRefusesAnUnreachableDependency(t *testing.T) {
	gateway := newTLSGateway(
		"http://127.0.0.1:1",
		"https://127.0.0.1:1",
		"http://127.0.0.1:1",
		pki.DefaultHost,
		FailClosed,
		string(tlsclient.Correct),
		0,
	)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, routeProtected, nil)
	request.Header.Set(headerAuthorization, bearerPrefix+"a-token")

	gateway.routes().ServeHTTP(recorder, request)

	if recorder.Code == http.StatusOK {
		t.Fatal(
			"the gateway served a request while its dependency was unreachable and its fail mode was closed",
		)
	}
}

func TestTheDependencyURLIsReducedToADialableAddress(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://host.docker.internal:58520", "host.docker.internal:58520"},
		{"http://127.0.0.1:9000", "127.0.0.1:9000"},

		{"127.0.0.1:9000", "127.0.0.1:9000"},
	}

	for _, each := range cases {
		t.Run(each.raw, func(t *testing.T) {
			if got := dialAddress(each.raw); got != each.want {
				t.Fatalf("dialAddress(%q) = %q, want %q",
					each.raw, got, each.want)
			}
		})
	}
}

func TestTheRouteByAddressChecksTheCertificateForTheAddressItDials(
	t *testing.T,
) {
	const address = "127.0.0.1"

	authority, err := pki.New(pki.Config{Host: address})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authority.Close() })
	if err := errors.Join(
		authority.Listen(address+":0"),
		authority.ListenTLS(address+":0"),
		authority.Disarm(),
	); err != nil {
		t.Fatal(err)
	}

	revocation, err := authority.Addr()
	if err != nil {
		t.Fatal(err)
	}
	dependency, err := authority.TLSAddr()
	if err != nil {
		t.Fatal(err)
	}
	dependency = strings.Replace(dependency, address, "localhost", 1)

	provider := newIdentityProvider()
	provider.issued[goodToken] = "operator"
	upstream := httptest.NewServer(provider.routes())
	t.Cleanup(upstream.Close)

	answers := func(mode tlsclient.Mode, route string) int {
		request := httptest.NewRequest(http.MethodGet, route, nil)
		request.Header.Set(headerAuthorization, bearerPrefix+goodToken)
		recorder := httptest.NewRecorder()

		newTLSGateway(
			upstream.URL, "https://"+dependency, "http://"+revocation,
			pki.DefaultHost, FailClosed, string(mode), shortTTL,
		).routes().ServeHTTP(recorder, request)

		return recorder.Code
	}

	if got := answers(tlsclient.Correct, routeByAddress); got != http.StatusOK {
		t.Fatalf(
			"the certificate names the address this route dials, and it answered %d, so no run can pass its baseline",
			got,
		)
	}
	if got := answers(tlsclient.Correct, routeProtected); got == http.StatusOK {
		t.Fatal(
			"the route by name accepted a certificate that names an address",
		)
	}

	if err := authority.Arm(
		pki.Trap{Kind: pki.NoIPSAN, Host: address},
	); err != nil {
		t.Fatal(err)
	}
	if got := answers(
		tlsclient.Correct, routeByAddress,
	); got != http.StatusForbidden {
		t.Fatalf("without an IP SAN the correct client answered %d", got)
	}
	if got := answers(
		tlsclient.SkipHostname, routeByAddress,
	); got != http.StatusOK {
		t.Fatalf("the client that checks no name answered %d", got)
	}
}

func TestTheTLSGatewayServesAgainstAnHonestAuthority(t *testing.T) {
	authority, err := pki.New(pki.Config{Host: pki.DefaultHost})
	if err != nil {
		t.Fatalf("build an authority: %v", err)
	}

	t.Cleanup(func() { _ = authority.Close() })

	if err := authority.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind revocation: %v", err)
	}

	if err := authority.ListenTLS("127.0.0.1:0"); err != nil {
		t.Fatalf("bind the dependency: %v", err)
	}

	if err := authority.Disarm(); err != nil {
		t.Fatalf("mint the honest chain: %v", err)
	}

	revocation, err := authority.Addr()
	if err != nil {
		t.Fatalf("revocation address: %v", err)
	}

	dependency, err := authority.TLSAddr()
	if err != nil {
		t.Fatalf("dependency address: %v", err)
	}

	client := tlsclient.New(tlsclient.Config{
		Mode:  tlsclient.Correct,
		Host:  pki.DefaultHost,
		Roots: authority.TrustedPool(),
	})

	decision := client.Decide(t.Context(), dependency)

	if !decision.Accepted {
		t.Fatalf(
			"the correct client refused khaos's own honest dependency at %s (%s); every tls experiment's baseline runs through this",
			dependency,
			decision.Reason,
		)
	}

	gateway := newTLSGateway(
		"http://127.0.0.1:1",
		dependency,
		"http://"+revocation,
		pki.DefaultHost,
		FailClosed,
		string(tlsclient.Correct),
		0,
	)

	fetched := gateway.trustStore(t.Context())

	refetch := tlsclient.New(tlsclient.Config{
		Mode:  tlsclient.Correct,
		Host:  pki.DefaultHost,
		Roots: fetched,
	})

	if again := refetch.Decide(t.Context(), dependency); !again.Accepted {
		t.Fatalf(
			"the gateway's own fetched trust store could not verify the honest dependency (%s); the anchor it reads from %s is not the one the chain needs",
			again.Reason,
			revocation+pki.RouteRoot,
		)
	}
}
