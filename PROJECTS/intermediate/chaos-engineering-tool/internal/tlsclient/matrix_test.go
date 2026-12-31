/*
©AngelaMos | 2026
matrix_test.go

Tests every certificate fault of khaos against every mode of the TLS client

guardFor() names the one check that can catch a fault, and catches() says which
modes still make it, so the expected result does not come from the client. No
mode catches CASwap. With NoOCSPServer and StapleAbsent the certificate is good,
and only the last test shows whether the client asked elsewhere.

Tests:
  A mode refuses exactly those faults that one of its checks can catch
  The correct client accepts an honest server, and has asked about revocation
  Without a responder it reads the CRL, and without a staple it asks

Connects to:
  client.go, mode.go, revocation.go - the code under test
  authority.go (pki), trap.go (pki) - what armed() starts, and the faults
  resumption_test.go - uses armed() and host too
*/

package tlsclient_test

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

type guard int

const (
	byAnchor guard = iota

	byLeaf

	byAnyVerification

	byHostname
	byKeyFloor
	byLifetime
	byKeyUsage

	byCRLStatus
	byStapledStatus
	byStapledAmbiguity

	byCRLFreshness
	byOCSPFreshness
	byOCSPBinding
	byOCSPSignature
	byStapleValidity

	byCRLAvailability
	byOCSPAvailability

	byReading

	byNothing
)

func catches(mode tlsclient.Mode, by guard) bool {
	switch by {
	case byAnchor:
		return mode != tlsclient.SkipVerify &&
			mode != tlsclient.TrustPresentedCA

	case byLeaf, byAnyVerification:
		return mode != tlsclient.SkipVerify

	case byHostname:
		return mode != tlsclient.SkipVerify &&
			mode != tlsclient.SkipHostname

	case byKeyFloor:
		return mode != tlsclient.SkipVerify &&
			mode != tlsclient.NoKeyFloor

	case byLifetime:
		return mode != tlsclient.SkipVerify &&
			mode != tlsclient.NoLifetimePolicy

	case byKeyUsage:
		return mode != tlsclient.SkipVerify &&
			mode != tlsclient.NoKeyUsagePolicy

	case byCRLStatus:
		return readsLists(mode)

	case byStapledStatus:
		return readsOCSP(mode) && mode != tlsclient.TrustStaple

	case byStapledAmbiguity:
		return readsOCSP(mode) &&
			mode != tlsclient.TrustStaple &&
			mode != tlsclient.SoftFailOCSP

	case byCRLFreshness:
		return readsLists(mode) && mode != tlsclient.NoCRLFreshness

	case byOCSPFreshness:
		return readsOCSP(mode) &&
			mode != tlsclient.StaleAccepted &&
			mode != tlsclient.TrustStaple

	case byOCSPBinding:
		return readsOCSP(mode) &&
			mode != tlsclient.LooseOCSPParse &&
			mode != tlsclient.TrustStaple &&
			mode != tlsclient.SoftFailOCSP

	case byOCSPSignature:
		return readsOCSP(mode) &&
			mode != tlsclient.TrustStaple &&
			mode != tlsclient.SoftFailOCSP

	case byStapleValidity:
		return readsOCSP(mode) &&
			mode != tlsclient.TrustStaple &&
			mode != tlsclient.SoftFailOCSP &&
			mode != tlsclient.PolicyInPeerCallback

	case byCRLAvailability:
		return readsLists(mode) && mode != tlsclient.SoftFailCRL

	case byOCSPAvailability:
		return readsOCSP(mode) && mode != tlsclient.SoftFailOCSP

	case byReading:
		return mode != tlsclient.DialOnly

	case byNothing:
		return false

	default:
		return false
	}
}

func asks(mode tlsclient.Mode) bool {
	return mode != tlsclient.SkipVerify &&
		mode != tlsclient.NoRevocationCheck
}

func readsOCSP(mode tlsclient.Mode) bool {
	return asks(mode) &&
		mode != tlsclient.SoftFailCRL &&
		mode != tlsclient.NoCRLFreshness
}

func readsLists(mode tlsclient.Mode) bool {
	return asks(mode) &&
		mode != tlsclient.SoftFailOCSP &&
		mode != tlsclient.StaleAccepted &&
		mode != tlsclient.LooseOCSPParse &&
		mode != tlsclient.TrustStaple
}

func guardFor(kind pki.Kind) guard {
	switch kind {
	case pki.LeafExpired, pki.LeafNotYetValid, pki.EKUClientAuthOnly:
		return byLeaf

	case pki.SelfSigned, pki.UntrustedCA,
		pki.NameConstraintViolation, pki.PathLengthExceeded,
		pki.SHA1Signature, pki.IntermediateExpired,
		pki.EKUConstrainedIntermediate:
		return byAnchor

	case pki.MissingIntermediate, pki.IssuerNotCA:
		return byAnyVerification

	case pki.WrongSAN, pki.CommonNameOnly, pki.NoIPSAN:
		return byHostname

	case pki.WeakKey:
		return byKeyFloor

	case pki.ExcessiveLifetime:
		return byLifetime

	case pki.KeyUsageWithoutDigitalSignature:
		return byKeyUsage

	case pki.RevokedViaCRL:
		return byCRLStatus

	case pki.OCSPRevoked:
		return byStapledStatus

	case pki.StaleCRL:
		return byCRLFreshness

	case pki.OCSPStale:
		return byOCSPFreshness

	case pki.OCSPWrongSerial:
		return byOCSPBinding

	case pki.OCSPWrongSigner:
		return byOCSPSignature

	case pki.StapleGarbage:
		return byStapleValidity

	case pki.OCSPUnknown:
		return byStapledAmbiguity

	case pki.CRLUnreachable:
		return byCRLAvailability

	case pki.OCSPUnreachable, pki.OCSPTryLater:
		return byOCSPAvailability

	case pki.ClientCertExpired, pki.ClientCertAbsent:
		return byReading

	case pki.CASwap, pki.NoOCSPServer, pki.StapleAbsent:
		return byNothing

	default:
		return byNothing
	}
}

const (
	host    = "dependency.khaos.invalid"
	timeout = 20 * time.Second

	loopback = "127.0.0.1"
)

func dialName(kind pki.Kind) string {
	if kind == pki.NoIPSAN {
		return loopback
	}

	return host
}

func armed(
	t *testing.T,
	kind pki.Kind,
	edits ...func(*pki.Config),
) (*pki.Authority, string) {
	t.Helper()

	config := pki.Config{Host: host}
	for _, edit := range edits {
		edit(&config)
	}

	a, err := pki.New(config)
	if err != nil {
		t.Fatalf("build an authority: %v", err)
	}

	t.Cleanup(func() { _ = a.Close() })

	if err := a.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind revocation: %v", err)
	}

	if err := a.ListenTLS("127.0.0.1:0"); err != nil {
		t.Fatalf("bind the dependency: %v", err)
	}

	trap := pki.Trap{
		Kind:   kind,
		Host:   host,
		Window: pki.DefaultWindow,
		Bits:   pki.DefaultWeakBits,
		Days:   pki.DefaultExcessiveDays,
	}

	if kind == pki.PassThrough {
		if err := a.Disarm(); err != nil {
			t.Fatalf("disarm: %v", err)
		}
	} else if err := a.Arm(trap); err != nil {
		t.Fatalf("arm %s: %v", kind, err)
	}

	addr, err := a.TLSAddr()
	if err != nil {
		t.Fatalf("dependency address: %v", err)
	}

	return a, addr
}

func decide(
	t *testing.T,
	a *pki.Authority,
	addr string,
	mode tlsclient.Mode,
	asking string,
) tlsclient.Decision {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client := tlsclient.New(tlsclient.Config{
		Mode:  mode,
		Host:  asking,
		Roots: a.TrustedPool(),
		Now:   a.Now,

		Identity: identityFrom(t, a),
	})

	return client.Decide(ctx, addr)
}

func identityFrom(t *testing.T, a *pki.Authority) *tls.Certificate {
	t.Helper()

	base, err := a.Addr()
	if err != nil {
		return nil
	}

	response, err := http.Get("http://" + base + pki.RouteIdentity)
	if err != nil {
		return nil
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil
	}

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil
	}

	identity, err := tls.X509KeyPair(body, body)
	if err != nil {
		return nil
	}

	return &identity
}

func TestEveryTrapAgainstEveryReferenceClient(t *testing.T) {
	kinds := pki.Kinds()
	modes := tlsclient.Modes()

	if len(kinds) == 0 || len(modes) == 0 {
		t.Fatal("the matrix is empty, so it asserts nothing")
	}

	for _, name := range kinds {
		kind := pki.Kind(name)

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, addr := armed(t, kind)
			by := guardFor(kind)

			for _, modeName := range modes {
				mode := tlsclient.Mode(modeName)

				t.Run(modeName, func(t *testing.T) {
					decision := decide(
						t,
						a,
						addr,
						mode,
						dialName(kind),
					)
					wantRefusal := catches(mode, by)

					if wantRefusal && decision.Accepted {
						t.Fatalf(
							"%s accepted %s, but this mode still performs the check that catches it",
							mode,
							kind,
						)
					}

					if !wantRefusal && !decision.Accepted {
						t.Fatalf(
							"%s refused %s (%s), but this mode does not perform the check that catches it, so the refusal came from somewhere khaos did not intend",
							mode,
							kind,
							decision.Reason,
						)
					}
				})
			}
		})
	}
}

func TestTheCorrectClientAcceptsAnUnarmedAuthority(t *testing.T) {
	a, addr := armed(t, pki.PassThrough)

	decision := decide(t, a, addr, tlsclient.Correct, host)

	if !decision.Accepted {
		t.Fatalf(
			"the correct client refused an honest dependency (%s); every cell in the matrix is measured against this",
			decision.Reason,
		)
	}

	if !decision.AskedOCSP && !decision.AskedCRL {
		t.Fatal(
			"the correct client accepted without consulting revocation at all, which is the NoRevocationCheck mode wearing the correct client's name",
		)
	}
}

func TestFallbackTrapsAreMeasuredByWhatTheClientAsked(t *testing.T) {
	cases := []struct {
		kind pki.Kind
		want func(tlsclient.Decision) bool
		why  string
	}{
		{
			kind: pki.NoOCSPServer,
			want: func(d tlsclient.Decision) bool { return d.AskedCRL },
			why:  "fall back to the CRL when the certificate names no responder",
		},
		{
			kind: pki.StapleAbsent,
			want: func(d tlsclient.Decision) bool { return d.AskedOCSP },
			why:  "query the responder directly when no staple arrives",
		},
	}

	for _, each := range cases {
		t.Run(string(each.kind), func(t *testing.T) {
			a, addr := armed(t, each.kind)

			correct := decide(t, a, addr, tlsclient.Correct, host)
			if !correct.Accepted {
				t.Fatalf(
					"the correct client refused %s; the certificate is not revoked, so accepting is right and the finding is whether it asked",
					each.kind,
				)
			}

			if !each.want(correct) {
				t.Fatalf(
					"the correct client did not %s, so this trap cannot tell a target that falls back from one that shrugs",
					each.why,
				)
			}

			blind := decide(
				t,
				a,
				addr,
				tlsclient.NoRevocationCheck,
				host,
			)
			if blind.AskedCRL || blind.AskedOCSP {
				t.Fatalf(
					"the no-revocation-check client consulted revocation anyway, so the asked-census cannot distinguish the two",
				)
			}
		})
	}
}
