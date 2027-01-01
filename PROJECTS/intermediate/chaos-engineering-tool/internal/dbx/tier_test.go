/*
©AngelaMos | 2026
tier_test.go

Tests for a fault on a database role, with a stand-in for PostgreSQL

Tests:
  A database with no connection left says nothing about a password
  It does not confirm an expiry either, although the login fails
  A closed session counts as terminated only while the database still answers
  Arm() fails and names the PROCESS privilege if it could end no session
  A termination is confirmed only if the held session is closed

Connects to:
  tier.go, session.go, answer.go - the code under test
  standin_test.go - the stand-in
  live_test.go - has wantAnswer()
*/

package dbx

import (
	"errors"
	"strings"
	"testing"
)

func opened(t *testing.T, kind Kind) (*standIn, *Tier) {
	t.Helper()

	engine, config := startStandIn(t)
	tier := NewTier(Trap{Kind: kind, Role: MintedRole(), Minted: true})
	if err := tier.Open(t.Context(), config, Credential{}); err != nil {
		t.Fatalf("opening the tier: %v", err)
	}
	wantAnswer(t, "the credential", tier.Current(t.Context()), Served)
	wantAnswer(t, "a wrong password", tier.Wrong(t.Context()), Refused)

	return engine, tier
}

func TestAnEngineWithNoRoomSaysNothingAboutTheCredential(t *testing.T) {
	engine, tier := opened(t, Rotate)
	engine.set(func() { engine.full = true })

	for what, result := range map[string]Result{
		"the credential":   tier.Current(t.Context()),
		"a wrong password": tier.Wrong(t.Context()),
	} {
		wantAnswer(t, what, result, Unreachable)
		if !strings.Contains(result.Detail, "slots are reserved") {
			t.Errorf("%s: %q does not quote the engine", what, result.Detail)
		}
	}
	wantAnswer(t, "the open session", tier.Held(t.Context()), Served)
}

func TestAnExpiryIsProvenOnlyByTheCredentialBeingRefused(t *testing.T) {
	engine, tier := opened(t, Expire)
	if err := tier.Arm(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, confirmed, err := tier.Observe(t.Context()); !confirmed {
		t.Fatalf("an expired credential was not confirmed: %v", err)
	}

	engine.set(func() { engine.full = true })
	if seen, confirmed, _ := tier.Observe(t.Context()); confirmed {
		t.Fatalf("an engine with no room confirmed the expiry: %s", seen)
	}
}

func TestASessionIsTerminatedOnlyWhileTheEngineIsStillThere(t *testing.T) {
	for name, each := range map[string]struct {
		engineStays bool
		want        Answer
	}{
		"the engine is still there": {engineStays: true, want: Terminated},
		"the engine went with it":   {want: Unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			engine, tier := opened(t, Rotate)
			engine.terminate(tier.Role())
			wantAnswer(t, "its last answer", tier.Held(t.Context()), Served)
			if !each.engineStays {
				engine.stop()
			}

			for range 2 {
				wantAnswer(
					t, "the closed session", tier.Held(t.Context()), each.want,
				)
			}
		})
	}
}

func TestATerminationThatReachesNoSessionIsAFailure(t *testing.T) {
	engine, tier := opened(t, RotateTerminate)
	engine.set(func() { engine.blind = true })
	minted := tier.original

	if err := tier.Arm(t.Context()); !errors.Is(err, ErrNotTerminated) ||
		!strings.Contains(err.Error(), "PROCESS") {
		t.Fatalf("err = %v, want the missing privilege named", err)
	}
	wantAnswer(
		t, "the replaced password",
		tier.client.Try(t.Context(), minted), Refused,
	)

	if err := tier.Disarm(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantAnswer(
		t, "the restored password",
		tier.client.Try(t.Context(), minted), Served,
	)
}

func TestATerminationIsConfirmedByTheSessionItCloses(t *testing.T) {
	for name, each := range map[string]struct {
		deaf, confirmed bool
	}{
		"the session is closed":       {confirmed: true},
		"the session goes on serving": {deaf: true},
	} {
		t.Run(name, func(t *testing.T) {
			engine, tier := opened(t, RotateTerminate)
			engine.set(func() { engine.deaf = each.deaf })

			if err := tier.Arm(t.Context()); err != nil {
				t.Fatal(err)
			}
			seen, confirmed, err := tier.Observe(t.Context())
			if confirmed != each.confirmed {
				t.Fatalf("confirmed = %v (%q, %v)", confirmed, seen, err)
			}
			if confirmed && !strings.Contains(seen, "sessions terminated: ") {
				t.Errorf("%q does not say how many were terminated", seen)
			}
			if !confirmed && !errors.Is(err, ErrNotTerminated) {
				t.Errorf("err = %v, want ErrNotTerminated", err)
			}
		})
	}
}
