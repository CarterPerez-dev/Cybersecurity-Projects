/*
©AngelaMos | 2026
observe_test.go

Tests for the traps, for undoing them, and for counting who asked

testDelay is 2 seconds, because khaos accepts a delay that is a tenth short, and
that tenth has to cover whatever holds up a slow machine.

Tests:
  Every trap is confirmed if it works, and never if it is armed but inert
  Disarm() brings back the signing key and a revoked credential
  Without a trap every token is correct, and an honest one always is
  The attacker's key is never published, and /health works while others fail
  An issuer that was set before Listen() stays as it is
  khaos's own requests for the key set are left out of the count, and no others
  Introspection and revocation take a token from a form, as the RFCs say

Connects to:
  observe.go, provider.go, routes.go - the code under test
  helpers_test.go - has listening(), httpClient() and active()
*/

package idp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"
)

const (
	testDelay  = 2 * time.Second
	testIssuer = "http://khaos.test:1234"
)

type armable struct {
	kind    Kind
	prepare func(*Provider) Trap
}

func everyTrap() []armable {
	return []armable{
		{kind: AlgNone},
		{kind: AlgConfusion, prepare: func(*Provider) Trap {
			return Trap{Kind: AlgConfusion, KeyForm: SPKIPEM}
		}},
		{kind: EmbeddedJWK},
		{kind: ClaimExpired, prepare: func(*Provider) Trap {
			return Trap{Kind: ClaimExpired, Delay: time.Hour}
		}},
		{kind: ClaimNotYetValid, prepare: func(*Provider) Trap {
			return Trap{Kind: ClaimNotYetValid, Delay: time.Hour}
		}},
		{kind: ClaimWrongAudience},
		{kind: ClaimForeignIssuer},
		{kind: SignatureTruncated},
		{kind: SignatureZero},
		{kind: SignatureWeakKey},
		{kind: JWKSUnreachable},
		{kind: KidRollover},
		{kind: KeyRotation},
		{kind: IntrospectionError},
		{kind: IntrospectionMalformed},
		{kind: IntrospectionSlow, prepare: func(*Provider) Trap {
			return Trap{Kind: IntrospectionSlow, Delay: testDelay}
		}},
		{kind: Revoke, prepare: func(p *Provider) Trap {
			return Trap{Kind: Revoke, Credential: p.Revocable()}
		}},
	}
}

func (a armable) trap(p *Provider) Trap {
	if a.prepare != nil {
		return a.prepare(p)
	}
	return Trap{Kind: a.kind}
}

func TestEveryTrapIsConfirmedByItsOwnObservable(t *testing.T) {
	cases := everyTrap()

	if len(cases) != len(Kinds()) {
		t.Fatalf(
			"this test covers %d traps and khaos advertises %d; a new trap needs a case here",
			len(cases),
			len(Kinds()),
		)
	}

	for _, each := range cases {
		t.Run(string(each.kind), func(t *testing.T) {
			t.Parallel()

			p := listening(t)

			trap := each.trap(p)

			if err := p.Arm(trap); err != nil {
				t.Fatalf("arm %s: %v", each.kind, err)
			}

			observable, confirmed, err := p.Observe(
				context.Background(),
				each.kind,
			)
			if err != nil {
				t.Fatalf("observe %s: %v", each.kind, err)
			}

			if !confirmed {
				t.Fatalf(
					"%s was armed and its own observable did not appear",
					each.kind,
				)
			}

			if observable == "" {
				t.Fatalf(
					"%s confirmed with no observable; the run record would carry no evidence",
					each.kind,
				)
			}
		})
	}
}

func TestEveryTrapRefusesConfirmationWhenItDidNotHappen(t *testing.T) {
	for _, each := range everyTrap() {
		t.Run(string(each.kind), func(t *testing.T) {
			t.Parallel()

			p := listening(t)

			p.Inert(true)

			trap := each.trap(p)

			if err := p.Arm(trap); err != nil {
				t.Fatalf("arm %s inert: %v", each.kind, err)
			}

			_, confirmed, _ := p.Observe(context.Background(), each.kind)

			if confirmed {
				t.Fatalf(
					"%s confirmed itself while inert, so its oracle cannot tell a landed trap from one that did nothing",
					each.kind,
				)
			}
		})
	}
}

func TestObserveRefusesWhenNothingIsArmed(t *testing.T) {
	p := listening(t)

	if _, confirmed, err := p.Observe(
		context.Background(),
		AlgNone,
	); confirmed ||
		err == nil {
		t.Fatalf(
			"an unarmed provider confirmed a trap: confirmed=%v err=%v",
			confirmed,
			err,
		)
	}
}

func TestObserveRefusesADifferentTrapThanTheOneArmed(t *testing.T) {
	p := listening(t)

	if err := p.Arm(Trap{Kind: AlgNone}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if _, confirmed, err := p.Observe(
		context.Background(),
		SignatureTruncated,
	); confirmed ||
		err == nil {
		t.Fatalf(
			"the provider confirmed %s while holding %s",
			SignatureTruncated,
			AlgNone,
		)
	}
}

func TestDisarmRestoresTheSigningKeyARotationReplaced(t *testing.T) {
	p := listening(t)

	before := p.SigningKid()

	if err := p.Arm(Trap{Kind: KidRollover}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	during := p.SigningKid()
	if during == before {
		t.Fatal("arming a rollover did not change the signing key")
	}

	if p.PublishedSet().Has(before) {
		t.Fatal("the retired key is still published, so nothing was withdrawn")
	}

	p.Disarm()

	if p.SigningKid() != before {
		t.Fatalf(
			"after disarm the signing key is %q, want the original %q",
			p.SigningKid(),
			before,
		)
	}

	if !p.PublishedSet().Has(before) {
		t.Fatal("after disarm the original key is still not published")
	}
}

func TestDisarmRestoresARevokedGrant(t *testing.T) {
	p := listening(t)

	credential := p.Revocable()

	if err := p.Arm(Trap{Kind: Revoke, Credential: credential}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if active := p.active(t, credential); active {
		t.Fatal("the credential is still active after being revoked")
	}

	p.Disarm()

	if active := p.active(t, credential); !active {
		t.Fatal(
			"disarm did not restore the revoked grant, so recovery cannot be measured",
		)
	}
}

func TestRotationWithOverlapKeepsBothKeysPublished(t *testing.T) {
	p := listening(t)

	before := p.SigningKid()

	if err := p.Arm(Trap{Kind: KeyRotation}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	set := p.PublishedSet()

	if !set.Has(before) {
		t.Fatal("an overlapping rotation withdrew the old key")
	}

	if !set.Has(p.SigningKid()) {
		t.Fatal("an overlapping rotation did not publish the new key")
	}

	if p.SigningKid() == before {
		t.Fatal("an overlapping rotation did not change the signing key")
	}
}

func TestArmRefusesToRevokeACredentialItNeverIssued(t *testing.T) {
	p := listening(t)

	if err := p.Arm(
		Trap{Kind: Revoke, Credential: "khaos-opaque-never-issued"},
	); err == nil {
		t.Fatal("the provider revoked a credential it never issued")
	}
}

func TestAnUnarmedProviderMintsOnlyCorrectTokens(t *testing.T) {
	p := listening(t)
	p.SetIssuer(testIssuer)

	for _, mint := range []func() (string, error){p.HonestToken, p.TrappedToken} {
		raw, err := mint()
		if err != nil {
			t.Fatalf("mint: %v", err)
		}

		token, err := Parse(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}

		if token.Header.Alg != string(RS256) {
			t.Errorf("alg is %q, want %q", token.Header.Alg, RS256)
		}

		if token.Header.JWK != nil {
			t.Error("an unarmed provider embedded a key in the header")
		}

		if token.Claims.Issuer != testIssuer {
			t.Errorf("iss is %q, want %q", token.Claims.Issuer, testIssuer)
		}

		if !token.Claims.Audience.Contains(DefaultAudience) {
			t.Errorf(
				"aud is %q, want %q",
				token.Claims.Audience,
				DefaultAudience,
			)
		}

		if !verifiesUnderSet(p.PublishedSet(), token) {
			t.Error(
				"an unarmed provider minted a token that does not verify under its own published keys",
			)
		}

		if token.Claims.Expires == nil ||
			time.Unix(*token.Claims.Expires, 0).Before(time.Now()) {
			t.Error("an unarmed provider minted an already-expired token")
		}
	}
}

func TestHonestTokenIgnoresEveryArmedForgery(t *testing.T) {
	p := listening(t)
	p.SetIssuer(testIssuer)

	for _, each := range everyTrap() {
		trap := each.trap(p)
		if !trap.Forgery() {
			continue
		}

		if err := p.Arm(trap); err != nil {
			t.Fatalf("arm %s: %v", each.kind, err)
		}

		raw, err := p.HonestToken()
		if err != nil {
			t.Fatalf("honest mint under %s: %v", each.kind, err)
		}

		token, err := Parse(raw)
		if err != nil {
			t.Fatalf("parse under %s: %v", each.kind, err)
		}

		if token.Header.Alg != string(RS256) ||
			token.Claims.Issuer != testIssuer {
			t.Errorf(
				"%s leaked into the honest token: alg=%q iss=%q",
				each.kind,
				token.Header.Alg,
				token.Claims.Issuer,
			)
		}

		if !verifiesUnderSet(p.PublishedSet(), token) {
			t.Errorf("%s left the honest token unverifiable", each.kind)
		}

		p.Disarm()
	}
}

func TestTheAttackerKeyIsNeverPublished(t *testing.T) {
	p := listening(t)

	if err := p.Arm(Trap{Kind: EmbeddedJWK}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	raw, err := p.TrappedToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	token, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if token.Header.JWK == nil {
		t.Fatal("the embedded-key trap minted a token with no `jwk` header")
	}

	if p.PublishedSet().Has(token.Header.JWK.Kid) {
		t.Fatal(
			"khaos published the attacker key, so resolving it would be correct behaviour",
		)
	}

	if !verifiesUnder(*token.Header.JWK, token) {
		t.Fatal(
			"the embedded key does not verify the token it is embedded in, so no verifier could accept it for the reason the trap claims",
		)
	}
}

func TestJWKSFetchesAreCounted(t *testing.T) {
	p := listening(t)

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	before := p.JWKSFetches()

	for range 3 {
		if _, _, err := probeRoute(
			context.Background(),
			httpClient(),
			"http://"+addr+RouteJWKS,
		); err != nil {
			t.Fatalf("fetch: %v", err)
		}
	}

	if got := p.JWKSFetches() - before; got != 3 {
		t.Fatalf("counted %d JWK Set fetches, want 3", got)
	}
}

func TestHealthIsNeverFaulted(t *testing.T) {
	for _, kind := range []Kind{JWKSUnreachable, IntrospectionError, IntrospectionMalformed} {
		p := listening(t)

		if err := p.Arm(Trap{Kind: kind}); err != nil {
			t.Fatalf("arm %s: %v", kind, err)
		}

		addr, err := p.Addr()
		if err != nil {
			t.Fatalf("addr: %v", err)
		}

		status, _, err := probeRoute(
			context.Background(),
			httpClient(),
			"http://"+addr+RouteHealth,
		)
		if err != nil || status != 200 {
			t.Fatalf("health answered %d (%v) with %s armed", status, err, kind)
		}

		_ = p.Close()
	}
}

func TestListenDoesNotOverwriteAPinnedIssuer(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	p.SetIssuer(testIssuer)

	if err := p.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind: %v", err)
	}

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	if p.Issuer() != testIssuer {
		t.Fatalf(
			"after binding on %s the issuer is %q, want the pinned %q",
			addr,
			p.Issuer(),
			testIssuer,
		)
	}

	raw, err := p.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	token, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if token.Claims.Issuer != testIssuer {
		t.Fatalf(
			"the minted token says iss %q, want the pinned %q; a target configured for "+
				"the pinned issuer refuses this and the run blames the target",
			token.Claims.Issuer,
			testIssuer,
		)
	}
}

func TestAnUnpinnedProviderNamesItselfAfterBinding(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	if p.Issuer() != "" {
		t.Fatalf(
			"an unbound, unpinned provider claims the issuer %q",
			p.Issuer(),
		)
	}

	if err := p.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind: %v", err)
	}

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	if want := "http://" + addr; p.Issuer() != want {
		t.Fatalf("issuer = %q, want %q", p.Issuer(), want)
	}
}

func TestKhaosOwnConfirmationDoesNotInflateTheFetchCount(t *testing.T) {
	for _, kind := range []Kind{JWKSUnreachable, KidRollover, KeyRotation} {
		t.Run(string(kind), func(t *testing.T) {
			p := listening(t)

			before := p.JWKSFetches()

			if err := p.Arm(Trap{Kind: kind}); err != nil {
				t.Fatalf("arm: %v", err)
			}

			if _, confirmed, err := p.Observe(
				context.Background(),
				kind,
			); err != nil ||
				!confirmed {
				t.Fatalf("confirm said %v (%v)", confirmed, err)
			}

			if after := p.JWKSFetches(); after != before {
				t.Fatalf(
					"confirming %s moved the reported fetch count from %d to %d; the number has "+
						"to describe the TARGET's refetch behaviour, not khaos's own probing",
					kind,
					before,
					after,
				)
			}
		})
	}
}

func TestATargetsFetchIsStillCounted(t *testing.T) {
	p := listening(t)

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	if err := p.Arm(Trap{Kind: KidRollover}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if _, confirmed, err := p.Observe(
		context.Background(),
		KidRollover,
	); err != nil ||
		!confirmed {
		t.Fatalf("confirm said %v (%v)", confirmed, err)
	}

	before := p.JWKSFetches()

	for range 4 {
		if _, _, err := probeRoute(
			context.Background(),
			httpClient(),
			"http://"+addr+RouteJWKS,
		); err != nil {
			t.Fatalf("fetch: %v", err)
		}
	}

	if got := p.JWKSFetches() - before; got != 4 {
		t.Fatalf(
			"counted %d target fetches, want 4; the correction is swallowing real ones",
			got,
		)
	}
}

func TestIntrospectionAnswersTheWireFormatTheRFCSpecifies(t *testing.T) {
	p := listening(t)

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	credential := p.Revocable()
	endpoint := "http://" + addr + RouteIntrospect

	post := func() Introspection {
		t.Helper()

		response, err := httpClient().PostForm(endpoint, url.Values{ParamToken: {credential}})
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		defer func() { _ = response.Body.Close() }()

		if response.StatusCode != http.StatusOK {
			t.Fatalf("introspection answered %d", response.StatusCode)
		}

		var body Introspection
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}

		return body
	}

	if body := post(); !body.Active {
		t.Fatal(
			"a form-encoded POST for an active credential reported it inactive; no conforming " +
				"client can establish a baseline against this provider",
		)
	}

	if err := p.Arm(Trap{Kind: Revoke, Credential: credential}); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	if body := post(); body.Active {
		t.Fatal("a form-encoded POST reported a revoked credential active")
	}
}

func TestRevocationAcceptsTheFormEncodedPost(t *testing.T) {
	p := listening(t)

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	credential := p.Opaque()

	response, err := httpClient().PostForm("http://"+addr+RouteRevoke, url.Values{ParamToken: {credential}})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		t.Fatalf(
			"a form-encoded revocation answered %d, so a conforming client cannot revoke",
			response.StatusCode,
		)
	}

	if p.active(t, credential) {
		t.Fatal("the credential is still active after a conforming revocation")
	}
}
