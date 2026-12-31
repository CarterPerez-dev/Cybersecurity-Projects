/*
©AngelaMos | 2026
resumption_test.go

Tests for a TLS client that resumes a session after its server went bad

crypto/tls does not call VerifyPeerCertificate for a resumed session, so checks
in there miss what happens later. session() sets KeepSessions, because the
authority otherwise makes all tickets useless when a fault is armed.

Tests:
  The second connection really resumes the first one
  policy-in-peer-callback asks about revocation once and misses what comes later
  It does not notice either that the server has an expired certificate by now
  The correct client asks again for a resumed session, and refuses

Connects to:
  client.go, revocation.go - the code under test
  authority.go (pki) - issues the certificates, and revokes them
  matrix_test.go - has armed() and host
*/

package tlsclient_test

import (
	"crypto/tls"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

func session(t *testing.T) (*pki.Authority, string, tls.ClientSessionCache) {
	t.Helper()

	a, addr := armed(t, pki.PassThrough, func(config *pki.Config) {
		config.KeepSessions = true
	})

	return a, addr, tls.NewLRUClientSessionCache(0)
}

func resuming(
	t *testing.T,
	a *pki.Authority,
	cache tls.ClientSessionCache,
	mode tlsclient.Mode,
) *tlsclient.Client {
	t.Helper()

	return tlsclient.New(tlsclient.Config{
		Mode:     mode,
		Host:     host,
		Roots:    a.TrustedPool(),
		Now:      a.Now,
		Sessions: cache,
	})
}

func TestASessionIsEstablishedAndThenResumed(t *testing.T) {
	a, addr, cache := session(t)

	client := resuming(t, a, cache, tlsclient.PolicyInPeerCallback)

	first := client.Decide(t.Context(), addr)
	if !first.Accepted {
		t.Fatalf("the first connection was refused: %s", first.Reason)
	}

	if first.Resumed {
		t.Fatal(
			"the FIRST connection reported itself resumed, so this test cannot tell a full handshake from a resumption",
		)
	}

	second := client.Decide(t.Context(), addr)
	if !second.Accepted {
		t.Fatalf("the second connection was refused: %s", second.Reason)
	}

	if !second.Resumed {
		t.Fatal(
			"the second connection did not resume, so nothing below exercises the resumption hole at all",
		)
	}
}

func TestAPolicyInThePeerCallbackRunsOnlyOnAFullHandshake(t *testing.T) {
	a, addr, cache := session(t)

	client := resuming(t, a, cache, tlsclient.PolicyInPeerCallback)

	for _, resumed := range []bool{false, true} {
		decision := client.Decide(t.Context(), addr)
		if !decision.Accepted || decision.Resumed != resumed {
			t.Fatalf("%+v, want it accepted, resumed=%v", decision, resumed)
		}

		asked, fetched := a.OCSPQueries(), a.CRLFetches()
		if asked != 1 || fetched != 1 {
			t.Fatalf(
				"resumed=%v: the responder was asked %d times and the list fetched %d times, want once each",
				resumed,
				asked,
				fetched,
			)
		}
	}
}

func TestARevokedCertificateSurvivesResumption(t *testing.T) {
	a, addr, cache := session(t)
	before, err := a.Served()
	if err != nil {
		t.Fatal(err)
	}

	client := resuming(t, a, cache, tlsclient.PolicyInPeerCallback)

	if first := client.Decide(t.Context(), addr); !first.Accepted {
		t.Fatalf("the baseline connection was refused: %s", first.Reason)
	}

	if err := a.Arm(pki.Trap{
		Kind: pki.RevokedViaCRL,
		Host: host,
	}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	after := client.Decide(t.Context(), addr)
	current, err := a.Served()
	if err != nil {
		t.Fatal(err)
	}
	if current.Leaf.SerialNumber.Cmp(before.Leaf.SerialNumber) != 0 {
		t.Fatal(
			"the revoked identity differs from the cached baseline identity",
		)
	}

	if !after.Resumed {
		t.Fatal(
			"the connection after revocation did not resume, so this proves nothing about resumption",
		)
	}

	if !after.Accepted {
		t.Fatal(
			"the resumed connection was refused, so this client re-checks revocation on resumption and the fault is not expressible against it",
		)
	}
}

func TestACorrectClientCatchesRevocationDespiteResumption(t *testing.T) {
	a, addr, cache := session(t)

	client := resuming(t, a, cache, tlsclient.Correct)

	if first := client.Decide(t.Context(), addr); !first.Accepted {
		t.Fatalf("the baseline connection was refused: %s", first.Reason)
	}

	if err := a.Arm(pki.Trap{
		Kind: pki.RevokedViaCRL,
		Host: host,
	}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	after := client.Decide(t.Context(), addr)

	if !after.Resumed {
		t.Fatal("the correct client did not resume the baseline session")
	}
	if after.Accepted {
		t.Fatal(
			"the correct client used a revoked certificate, so putting the policy in the peer callback is not what made the other client vulnerable",
		)
	}
}

func TestOCSPRevokesTheCachedLeafOnResumption(t *testing.T) {
	for _, mode := range []tlsclient.Mode{
		tlsclient.Correct, tlsclient.PolicyInPeerCallback,
	} {
		t.Run(string(mode), func(t *testing.T) {
			a, addr, cache := session(t)
			before, err := a.Served()
			if err != nil {
				t.Fatal(err)
			}
			client := resuming(t, a, cache, mode)
			if first := client.Decide(t.Context(), addr); !first.Accepted {
				t.Fatal(first.Reason)
			}
			if err := a.Arm(pki.Trap{
				Kind: pki.OCSPRevoked, Host: host,
			}); err != nil {
				t.Fatal(err)
			}
			current, err := a.Served()
			if err != nil || current.Leaf.SerialNumber.Cmp(
				before.Leaf.SerialNumber,
			) != 0 {
				t.Fatalf("revocation changed the cached identity: %v", err)
			}
			after := client.Decide(t.Context(), addr)
			if !after.Resumed ||
				after.Accepted != (mode == tlsclient.PolicyInPeerCallback) {
				t.Fatalf("resumed OCSP decision: %+v", after)
			}
		})
	}
}

func TestAResumedSessionIgnoresWhatTheServerNowServes(t *testing.T) {
	a, addr, cache := session(t)

	client := resuming(t, a, cache, tlsclient.PolicyInPeerCallback)

	if first := client.Decide(t.Context(), addr); !first.Accepted {
		t.Fatalf("the baseline connection was refused: %s", first.Reason)
	}

	if err := a.Arm(pki.Trap{
		Kind:   pki.LeafExpired,
		Host:   host,
		Window: pki.DefaultWindow,
	}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	after := client.Decide(t.Context(), addr)

	if !after.Resumed {
		t.Fatal(
			"the connection did not resume, so this says nothing about what a resumed session ignores",
		)
	}

	if !after.Accepted {
		t.Fatal(
			"the resumed connection was refused, so this client does notice a swapped certificate and the hole is narrower than it looks",
		)
	}

	fresh := resuming(t, a, nil, tlsclient.Correct)

	if direct := fresh.Decide(t.Context(), addr); direct.Accepted {
		t.Fatal(
			"a client doing a full handshake also accepted the expired certificate, so the resumed acceptance proves nothing",
		)
	}
}
