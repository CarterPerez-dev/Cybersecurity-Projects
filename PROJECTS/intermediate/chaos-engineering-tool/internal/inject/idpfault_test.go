/*
©AngelaMos | 2026
idpfault_test.go

Tests for the identity faults, with the real provider on loopback

testDelay is 2 seconds, because khaos accepts a delay that is a tenth short, and
that tenth has to cover whatever holds up a slow machine.

Tests:
  Every registered fault can be applied, confirmed and reverted
  The journal has the kind, the delay and the key form of the fault
  Without the provider all steps fail, except that a revert succeeds
  A fault that this run did not arm is refused
  Plan gets the credential to revoke from the provider

Connects to:
  idpfault.go, registry.go - the code under test
  provider.go, observe.go (idp) - the provider that provider() starts
  proxyfault_test.go - uses testDelay too
*/

package inject

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const testDelay = 2 * time.Second

func traps(p *idp.Provider) []idp.Trap {
	return []idp.Trap{
		{Kind: idp.AlgNone},
		{Kind: idp.AlgConfusion, KeyForm: idp.SPKIPEM},
		{Kind: idp.EmbeddedJWK},
		{Kind: idp.ClaimExpired, Delay: time.Hour},
		{Kind: idp.ClaimNotYetValid, Delay: time.Hour},
		{Kind: idp.ClaimWrongAudience},
		{Kind: idp.ClaimForeignIssuer},
		{Kind: idp.SignatureTruncated},
		{Kind: idp.SignatureZero},
		{Kind: idp.SignatureWeakKey},
		{Kind: idp.JWKSUnreachable},
		{Kind: idp.KidRollover},
		{Kind: idp.KeyRotation},
		{Kind: idp.IntrospectionError},
		{Kind: idp.IntrospectionMalformed},
		{Kind: idp.IntrospectionSlow, Delay: testDelay},
		{Kind: idp.Revoke, Credential: p.Revocable()},
	}
}

func TestEveryIdentityTrapAppliesConfirmsAndReverts(t *testing.T) {
	provider := provider(t)
	all := traps(provider)

	registered := 0
	for _, kind := range Kinds() {
		if strings.HasPrefix(kind, KindIdPPrefix) {
			registered++
		}
	}

	if registered != len(all) {
		t.Fatalf(
			"this test covers %d identity traps but %d are registered",
			len(all),
			registered,
		)
	}

	ctx := context.Background()
	target := dockerx.Target{ID: "abc", Name: "a-verifier"}

	for _, trap := range all {
		t.Run(string(trap.Kind), func(t *testing.T) {
			env := Env{IdP: provider, IdPTrap: trap}

			mutator, err := Lookup(IdPKind(trap.Kind))
			if err != nil {
				t.Fatalf("lookup: %v", err)
			}

			if describe := mutator.Describe(
				env,
				target,
			); !strings.Contains(
				describe,
				target.Name,
			) {
				t.Errorf("the plan line does not name the target: %s", describe)
			}

			payload, err := mutator.Plan(ctx, env, target)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}

			if err := mutator.Apply(ctx, env, target, payload); err != nil {
				t.Fatalf("apply: %v", err)
			}

			observable, confirmed, err := mutator.Confirm(ctx, env, target)
			if err != nil || !confirmed {
				t.Fatalf(
					"confirm said %v (%v) with %s armed",
					confirmed,
					err,
					trap.Kind,
				)
			}

			if observable == "" {
				t.Fatal(
					"confirmed with no observable, so the run record would carry no evidence",
				)
			}

			if err := mutator.Revert(ctx, env, journal.Record{}); err != nil {
				t.Fatalf("revert: %v", err)
			}

			if _, confirmed, _ := mutator.Confirm(ctx, env, target); confirmed {
				t.Fatal("the trap still confirms itself after being reverted")
			}
		})
	}
}

func TestTheJournalledTrapRoundTrips(t *testing.T) {
	provider := provider(t)

	for _, trap := range traps(provider) {
		env := Env{IdP: provider, IdPTrap: trap}

		mutator, err := Lookup(IdPKind(trap.Kind))
		if err != nil {
			t.Fatalf("lookup %s: %v", trap.Kind, err)
		}

		payload, err := mutator.Plan(
			context.Background(),
			env,
			dockerx.Target{},
		)
		if err != nil {
			t.Fatalf("plan %s: %v", trap.Kind, err)
		}

		record := journal.Record{Payload: payload}

		var back idp.Trap
		if err := record.DecodePayload(&back); err != nil {
			t.Fatalf("decode %s: %v", trap.Kind, err)
		}

		if back.Kind != trap.Kind || back.Delay != trap.Delay ||
			back.KeyForm != trap.KeyForm {
			t.Errorf(
				"%s did not round-trip: got %+v want %+v",
				trap.Kind,
				back,
				trap,
			)
		}
	}
}

func TestApplyingAnIdentityTrapWithNoProviderIsRefused(t *testing.T) {
	mutator, err := Lookup(IdPKind(idp.AlgNone))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	if _, err := mutator.Plan(
		context.Background(),
		Env{},
		dockerx.Target{},
	); err == nil {
		t.Fatal("planning an identity trap with no provider succeeded")
	}

	if err := mutator.Apply(
		context.Background(),
		Env{},
		dockerx.Target{},
		nil,
	); err == nil {
		t.Fatal("applying an identity trap with no provider succeeded")
	}

	if _, confirmed, err := mutator.Confirm(
		context.Background(),
		Env{},
		dockerx.Target{},
	); confirmed ||
		err == nil {
		t.Fatal("confirming an identity trap with no provider succeeded")
	}
}

func TestRevertingWithoutAProviderIsResolvedRatherThanFailed(t *testing.T) {
	mutator, err := Lookup(IdPKind(idp.AlgNone))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	if err := mutator.Revert(
		context.Background(),
		Env{},
		journal.Record{},
	); err != nil {
		t.Fatalf("revert on a cold start returned %v; it must resolve", err)
	}
}

func TestAMutationRefusesATrapTheRunDidNotArm(t *testing.T) {
	provider := provider(t)

	mutator, err := Lookup(IdPKind(idp.AlgNone))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	env := Env{IdP: provider, IdPTrap: idp.Trap{Kind: idp.SignatureTruncated}}

	if _, err := mutator.Plan(
		context.Background(),
		env,
		dockerx.Target{},
	); err == nil {
		t.Fatal(
			"a run holding signature-truncated planned an alg-none mutation",
		)
	}
}

func TestRevokeResolvesItsCredentialAtInjectTime(t *testing.T) {
	fresh, err := idp.New(idp.Config{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	mutator, err := Lookup(IdPKind(idp.Revoke))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	bare := Env{IdP: fresh, IdPTrap: idp.Trap{Kind: idp.Revoke}}

	if _, err := mutator.Plan(
		context.Background(),
		bare,
		dockerx.Target{},
	); err == nil {
		t.Fatal(
			"planning a revocation succeeded before any credential was issued",
		)
	}

	credential := fresh.Revocable()

	payload, err := mutator.Plan(context.Background(), bare, dockerx.Target{})
	if err != nil {
		t.Fatalf("plan after issuing: %v", err)
	}

	var resolved idp.Trap
	if err := (journal.Record{Payload: payload}).DecodePayload(
		&resolved,
	); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if resolved.Credential != credential {
		t.Fatalf(
			"the journalled trap revokes %q, want the credential the probe issued, %q",
			resolved.Credential,
			credential,
		)
	}
}

func provider(t *testing.T) *idp.Provider {
	t.Helper()

	p, err := idp.New(idp.Config{})
	if err != nil {
		t.Fatalf("build a provider: %v", err)
	}

	if err := p.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind a provider: %v", err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}
