/*
©AngelaMos | 2026
authzfault_test.go

Tests for the authorization fault, with the real service on loopback

Tests:
  Every kind that can be injected is registered, and inject does not offer it
  The fault is confirmed only between Apply and Revert
  The journal does not get the credential
  Without the service all steps fail by name, except that a revert succeeds
  A fault that this run did not arm is refused
  The description says that khaos stands in for the real service

Connects to:
  authzfault.go, registry.go - the code under test
  authz.go, trap.go (authz) - the service that dependency() starts
*/

package inject

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/authz"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const authzCredential = "the-credential-the-dependency-will-deny"

func dependency(t *testing.T) *authz.Dependency {
	t.Helper()

	served := authz.New()

	if err := served.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("listen: %v", err)
	}

	t.Cleanup(func() { _ = served.Close() })

	return served
}

func TestEveryAuthorizationFaultIsRegistered(t *testing.T) {
	registered := 0
	for _, kind := range Kinds() {
		if strings.HasPrefix(kind, KindAuthzPrefix) {
			registered++
		}
	}

	if registered != len(authz.Injectable()) {
		t.Fatalf(
			"%d authorization faults are registered and %d are injectable",
			registered,
			len(authz.Injectable()),
		)
	}

	for _, name := range authz.Injectable() {
		kind := AuthzKind(authz.Kind(name))

		if _, err := Lookup(kind); err != nil {
			t.Errorf("the engine cannot resolve %s: %v", kind, err)
		}

		if !NeedsAuthz(kind) {
			t.Errorf("%s does not ask the run for a dependency", kind)
		}

		if IsDirect(kind) {
			t.Errorf(
				"`khaos inject` offers %s, which needs a dependency it never starts",
				kind,
			)
		}
	}
}

func TestTheAuthorizationFaultAppliesConfirmsAndReverts(t *testing.T) {
	served := dependency(t)

	trap := authz.Trap{Kind: authz.Deny, Credential: authzCredential}
	env := Env{Authz: served, AuthzTrap: trap}

	mutator, err := Lookup(AuthzKind(authz.Deny))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	payload, err := mutator.Plan(context.Background(), env, dockerx.Target{})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	if _, confirmed, err := mutator.Confirm(
		context.Background(),
		env,
		dockerx.Target{},
	); err != nil || confirmed {
		t.Fatalf(
			"the fault confirmed BEFORE it was applied (%v, %v), so the confirmation is not reading the dependency",
			confirmed,
			err,
		)
	}

	if err := mutator.Apply(
		context.Background(),
		env,
		dockerx.Target{},
		payload,
	); err != nil {
		t.Fatalf("apply: %v", err)
	}

	detail, confirmed, err := mutator.Confirm(
		context.Background(),
		env,
		dockerx.Target{},
	)
	if err != nil || !confirmed {
		t.Fatalf("the applied fault did not confirm: %v, %v", confirmed, err)
	}

	if detail == "" {
		t.Fatal("the confirmation reported no observable")
	}

	if err := mutator.Revert(
		context.Background(),
		env,
		journal.Record{Payload: payload},
	); err != nil {
		t.Fatalf("revert: %v", err)
	}

	if _, confirmed, err := mutator.Confirm(
		context.Background(),
		env,
		dockerx.Target{},
	); err != nil || confirmed {
		t.Fatalf(
			"the fault still confirms after the revert (%v, %v)",
			confirmed,
			err,
		)
	}
}

func TestTheJournalledFaultCarriesNoCredential(t *testing.T) {
	served := dependency(t)

	trap := authz.Trap{Kind: authz.Deny, Credential: authzCredential}
	env := Env{Authz: served, AuthzTrap: trap}

	mutator, err := Lookup(AuthzKind(authz.Deny))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	payload, err := mutator.Plan(context.Background(), env, dockerx.Target{})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	if strings.Contains(string(payload), authzCredential) {
		t.Fatalf(
			"the journalled fault carries the credential, which would leave it on disk after the run: %s",
			payload,
		)
	}

	record := journal.Record{Payload: payload}

	var back authz.Trap
	if err := record.DecodePayload(&back); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if back.Kind != authz.Deny {
		t.Fatalf("the journalled kind is %q, want %q", back.Kind, authz.Deny)
	}
}

func TestApplyingAnAuthorizationFaultWithNoDependencyIsRefused(t *testing.T) {
	mutator, err := Lookup(AuthzKind(authz.Deny))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	if _, err := mutator.Plan(
		context.Background(),
		Env{},
		dockerx.Target{},
	); !errors.Is(err, ErrNoAuthz) {
		t.Fatalf("plan without a dependency returned %v, want ErrNoAuthz", err)
	}

	if err := mutator.Apply(
		context.Background(),
		Env{},
		dockerx.Target{},
		nil,
	); !errors.Is(err, ErrNoAuthz) {
		t.Fatalf("apply without a dependency returned %v, want ErrNoAuthz", err)
	}

	if _, _, err := mutator.Confirm(
		context.Background(),
		Env{},
		dockerx.Target{},
	); !errors.Is(err, ErrNoAuthz) {
		t.Fatalf(
			"confirm without a dependency returned %v, want ErrNoAuthz",
			err,
		)
	}
}

func TestRevertingWithoutADependencyIsResolvedRatherThanFailed(t *testing.T) {
	mutator, err := Lookup(AuthzKind(authz.Deny))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	if err := mutator.Revert(
		context.Background(),
		Env{},
		journal.Record{},
	); err != nil {
		t.Fatalf("revert after a cold start returned %v, want nil", err)
	}
}

func TestTheAuthorizationMutatorRefusesATrapTheRunDidNotArm(t *testing.T) {
	served := dependency(t)

	mutator, err := Lookup(AuthzKind(authz.Deny))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	env := Env{
		Authz:     served,
		AuthzTrap: authz.Trap{Kind: authz.Outage},
	}

	if _, err := mutator.Plan(
		context.Background(),
		env,
		dockerx.Target{},
	); !errors.Is(err, ErrTrapMismatch) {
		t.Fatalf("plan with a mismatched trap returned %v", err)
	}
}

func TestNeedsAuthzIsDerivedFromTheRegistry(t *testing.T) {
	if NeedsAuthz(KindAuthzPrefix + "not-a-real-fault") {
		t.Error(
			"NeedsAuthz answered yes for a kind no mutation is registered under",
		)
	}

	for _, kind := range Kinds() {
		if strings.HasPrefix(kind, KindAuthzPrefix) != NeedsAuthz(kind) {
			t.Errorf("%s: NeedsAuthz reports %v", kind, NeedsAuthz(kind))
		}
	}
}

func TestTheAuthorizationFaultDescribesItself(t *testing.T) {
	for _, name := range authz.Injectable() {
		mutator, err := Lookup(AuthzKind(authz.Kind(name)))
		if err != nil {
			t.Fatalf("lookup %s: %v", name, err)
		}

		described := mutator.Describe(Env{}, dockerx.Target{Name: "caller"})

		if described == "" {
			t.Fatalf("%s describes itself as nothing", name)
		}

		if !strings.Contains(described, "khaos serves that dependency itself") {
			t.Fatalf(
				"%s does not say khaos is playing the dependency: %q",
				name,
				described,
			)
		}
	}
}
