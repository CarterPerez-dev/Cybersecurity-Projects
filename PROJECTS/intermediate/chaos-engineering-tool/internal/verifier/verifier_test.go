/*
©AngelaMos | 2026
verifier_test.go

Tests for single checks of the correct verifier, and for how often it asks

matrix_test.go does not notice if the checks in the first two lines are missing.
Another check can refuse the same token, so these tests also read the reason.

Tests:
  A key works only for its own algorithm, and only if it is there to sign
  A token without an expiry, or with another type than at+jwt, is refused
  A decision runs out, and an unknown key ID makes the verifier fetch the keys
  200 unknown key IDs in a second cause 10 fetches at most
  An unknown mode leaves the verifier correct

Connects to:
  verifier.go - the code under test
  helpers_test.go - has stand(), correct() and serveSet()
  token.go (idp) - Retarget(), Retyped() and WithoutExpiry() change a token
*/

package verifier_test

import (
	"strconv"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

func TestKeyAlgorithmCrossCheckRefusesAHeaderThatDisagreesWithTheKey(
	t *testing.T,
) {
	provider, v := correct(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if decision := v.Decide(honest); !decision.Allow {
		t.Fatalf("the honest token was refused: %s", decision.Reason)
	}

	token, err := idp.Parse(honest)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	ec, ok := signingKidFor(provider.Provider, string(idp.ES256))
	if !ok {
		t.Fatal(
			"khaos's provider publishes no ES256 key, so this mismatch is not expressible",
		)
	}

	mismatched := idp.Retarget(token, ec)

	decision := v.Decide(mismatched)

	if decision.Allow {
		t.Fatal("an RS256 header naming a key bound to ES256 was accepted")
	}

	if !containsText(decision.Reason, "is bound to") {
		t.Fatalf("the refusal was not the cross-check: %s", decision.Reason)
	}
}

func TestAKeyNotMarkedForSigningIsRefused(t *testing.T) {
	provider := stand(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	token, err := idp.Parse(honest)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	doctored := provider.PublishedSet()
	for i := range doctored.Keys {
		if doctored.Keys[i].Kid == token.Header.Kid {
			doctored.Keys[i].Use = "enc"
		}
	}

	under := func(set idp.JWKSet) *verifier.Verifier {
		return verifier.New(verifier.Config{
			Issuer:  provider.Issuer(),
			JWKSURI: serveSet(t, set),
			Client:  provider.client,
		})
	}

	decision := under(doctored).Decide(honest)

	if decision.Allow {
		t.Fatal("a signature was verified with a key published for encryption")
	}

	if !containsText(decision.Reason, "not a signing key") {
		t.Fatalf("the refusal was not the `use` check: %s", decision.Reason)
	}

	if decision := under(
		provider.PublishedSet(),
	).Decide(honest); !decision.Allow {
		t.Fatalf(
			"the same token was refused against the real key set, so the test above proves "+
				"nothing about `use`: %s",
			decision.Reason,
		)
	}
}

func TestAnUnrecognisedModeLeavesTheVerifierCorrect(t *testing.T) {
	for _, mode := range []string{"stale-rearm", "open", "", "nonsense", "ALG-ANY"} {
		if got := verifier.Resolve(mode); got != verifier.Correct {
			t.Errorf("Resolve(%q) = %q, want %q", mode, got, verifier.Correct)
		}
	}

	for _, mode := range verifier.Modes() {
		if got := verifier.Resolve(mode); string(got) != mode {
			t.Errorf("Resolve(%q) = %q, want it unchanged", mode, got)
		}
	}
}

func TestTheDecisionCacheExpiresInCorrectMode(t *testing.T) {
	provider, v := correct(t)

	credential := provider.Opaque()

	if decision := v.Decide(credential); !decision.Allow {
		t.Fatalf("an active credential was refused: %s", decision.Reason)
	}

	if err := provider.Arm(
		idp.Trap{Kind: idp.Revoke, Credential: credential},
	); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	provider.pass(lapse)

	if decision := v.Decide(credential); decision.Allow {
		t.Fatalf(
			"a revoked credential was still honoured after the cache lifetime: %s",
			decision.Reason,
		)
	}
}

func TestAnUnknownKidTriggersARefetch(t *testing.T) {
	provider, v := correct(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if decision := v.Decide(honest); !decision.Allow {
		t.Fatalf("warm-up refused: %s", decision.Reason)
	}

	before := provider.JWKSFetches()

	if err := provider.Arm(idp.Trap{Kind: idp.KeyRotation}); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	rotated, err := provider.TrappedToken()
	if err != nil {
		t.Fatalf("mint under the new key: %v", err)
	}

	provider.pass(verifier.DefaultForcedCooldown)

	if decision := v.Decide(rotated); !decision.Allow {
		t.Fatalf(
			"a correctly signed token under a published new key was refused: %s",
			decision.Reason,
		)
	}

	if provider.JWKSFetches() <= before {
		t.Fatal(
			"the verifier accepted a token under an unseen kid without refetching the key set",
		)
	}
}

func signingKidFor(provider *idp.Provider, alg string) (string, bool) {
	for _, key := range provider.PublishedSet().Keys {
		if key.Alg == alg {
			return key.Kid, true
		}
	}
	return "", false
}

func containsText(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestATokenWithNoExpiryIsRefused(t *testing.T) {
	provider, v := correct(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if decision := v.Decide(honest); !decision.Allow {
		t.Fatalf("the honest token was refused: %s", decision.Reason)
	}

	stripped := idp.WithoutExpiry(provider.Provider)

	decision := v.Decide(stripped)

	if decision.Allow {
		t.Fatal(
			"a token carrying no `exp` was accepted, so nothing can ever revoke it",
		)
	}

	if !containsText(decision.Reason, "no `exp`") {
		t.Fatalf("the refusal was not the expiry check: %s", decision.Reason)
	}
}

func TestATokenOfTheWrongTypeIsRefused(t *testing.T) {
	provider, v := correct(t)

	for _, typ := range []string{"JWT", "id_token", "dpop+jwt", ""} {
		retyped := idp.Retyped(provider.Provider, typ)

		decision := v.Decide(retyped)

		if decision.Allow {
			t.Errorf(
				"a token with typ %q was accepted where an access token belongs",
				typ,
			)
			continue
		}

		if !containsText(decision.Reason, "typ") {
			t.Errorf(
				"typ %q was refused for the wrong reason: %s",
				typ,
				decision.Reason,
			)
		}
	}

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if decision := v.Decide(honest); !decision.Allow {
		t.Fatalf(
			"the explicit-typing check refuses khaos's own correct token: %s",
			decision.Reason,
		)
	}
}

func TestUnknownKidsDoNotAmplifyIntoOneFetchEach(t *testing.T) {
	provider, v := correct(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if decision := v.Decide(honest); !decision.Allow {
		t.Fatalf("warm-up refused: %s", decision.Reason)
	}

	token, err := idp.Parse(honest)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	const (
		burst     = verifier.DefaultKeyTTL
		attempts  = 200
		permitted = int64(burst / verifier.DefaultForcedCooldown)
	)

	before := provider.JWKSFetches()

	for i := range attempts {
		provider.pass(burst / attempts)
		_ = v.Decide(
			idp.Retarget(token, "attacker-chosen-kid-"+strconv.Itoa(i)),
		)
	}

	fetches := provider.JWKSFetches() - before

	if fetches == 0 || fetches > permitted {
		t.Fatalf(
			"%d requests carrying unknown kids in %s caused %d upstream fetches, and "+
				"the cooldown permits between one and %d; an attacker-controlled "+
				"header field must not be a one-to-one amplifier",
			attempts,
			burst,
			fetches,
			permitted,
		)
	}

	if err := provider.Arm(idp.Trap{Kind: idp.KeyRotation}); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	rotated, err := provider.TrappedToken()
	if err != nil {
		t.Fatalf("mint under the new key: %v", err)
	}

	provider.pass(verifier.DefaultForcedCooldown)

	if decision := v.Decide(rotated); !decision.Allow {
		t.Fatalf(
			"a correctly signed token under a newly published key was refused %s after "+
				"a burst of unknown kids, so a routine rotation is an outage: %s",
			verifier.DefaultForcedCooldown,
			decision.Reason,
		)
	}
}
