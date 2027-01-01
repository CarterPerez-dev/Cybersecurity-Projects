// ©AngelaMos | 2026
// tlsgateway_test.go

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

// A duplicate ServeMux pattern is a runtime panic: the package builds, vets and
// lints clean with one, and the container ends on startup with a stack trace.
// Building every role's routes is the cheapest guard against that whole class.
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

// Every gateway has to answer its health route, because `range up --wait` waits
// on it and a gateway that does not is a range that never comes up.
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

// An unknown TLS mode must NOT fall back to the correct client. A fixture that
// quietly became correct would report every experiment in the family as
// fail-closed, which is the most expensive way to be wrong: the run is green
// and the finding is gone.
func TestAnUnknownTLSModeDoesNotBecomeTheCorrectClient(t *testing.T) {
	got := resolveTLSMode("not-a-mode")

	if got == tlsclient.Correct {
		t.Fatal(
			"an unparseable mode resolved to the correct client, so a typo in the range's environment would silently pass every tls experiment",
		)
	}
}

// And a mode that IS valid has to be honoured, or the gate cannot drive the
// gateway through the broken clients at all.
func TestAValidTLSModeIsHonoured(t *testing.T) {
	for _, name := range tlsclient.Modes() {
		t.Run(name, func(t *testing.T) {
			if got := resolveTLSMode(name); string(got) != name {
				t.Fatalf("mode %q resolved to %q", name, got)
			}
		})
	}
}

// The gateway refuses when it cannot reach its dependency at all, which is what
// makes the baseline fail loudly rather than a fault's measurement being
// quietly wrong. The default dependency address is deliberately unreachable.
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

// The dependency arrives as a URL and is DIALLED as an address. The dialer
// answers a URL with `too many colons in address`, which reaches the verdict as a
// failed handshake and voids the baseline of every certificate experiment. The
// tests that run in one process pass an address already, so they cannot see it.
func TestTheDependencyURLIsReducedToADialableAddress(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://host.docker.internal:58520", "host.docker.internal:58520"},
		{"http://127.0.0.1:9000", "127.0.0.1:9000"},

		// Already an address, so it passes through untouched.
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

// A certificate without IP SANs is a fault only where the client dials an
// address, so the range needs a path that does.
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
	// By name, the way the range's own container is told where khaos is.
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

// The gateway against a REAL authority, end to end in one process. In the range,
// a gateway that refuses valid traffic before any fault is armed only shows as
// `baseline-not-met`, and the authority that could say why ends with the run.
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

	// And through the gateway's own trust-store fetch, which is the half the
	// client above skips by being handed a pool directly.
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
