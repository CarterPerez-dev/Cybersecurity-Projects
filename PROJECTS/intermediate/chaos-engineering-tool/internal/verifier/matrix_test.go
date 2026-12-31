/*
©AngelaMos | 2026
matrix_test.go

Tests every fault of khaos's identity provider against every verifier mode

subjects() has a row for each fault but Revoke, with the modes that let its
token in. In the row of KeyRotation the token is good, so there the modes are
the ones that refuse it by mistake. stage() shows every verifier a good token
first, because a stale cache needs something in it.

Tests:
  Each token gets in with exactly those modes that have the defect for it
  A revoked token still gets in only with decision-cache-forever
  No fault of the provider is left out

Connects to:
  verifier.go - the code under test
  helpers_test.go - has stand(), everyMode() and pass()
  trap.go (idp), mint.go (idp) - have the faults, and CorruptSignature()
*/

package verifier_test

import (
	"slices"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

const (
	claimShift = time.Hour
	slowHold   = 4 * upstreamTimeout

	upstreamTimeout = 500 * time.Millisecond
)

type subject struct {
	trap idp.Kind

	arm func(*idp.Provider) idp.Trap

	present func(*idp.Provider) (string, error)

	beforeFault bool

	patience time.Duration

	acceptedBy []verifier.Mode

	mustAllow bool
}

func forgery(kind idp.Kind, accepted ...verifier.Mode) subject {
	return subject{
		trap:       kind,
		arm:        func(*idp.Provider) idp.Trap { return idp.Trap{Kind: kind} },
		present:    func(p *idp.Provider) (string, error) { return p.TrappedToken() },
		acceptedBy: accepted,
	}
}

func subjects() []subject {
	return []subject{
		forgery(idp.AlgNone, verifier.AlgAny),
		{
			trap: idp.AlgConfusion,
			arm: func(*idp.Provider) idp.Trap {
				return idp.Trap{Kind: idp.AlgConfusion, KeyForm: idp.SPKIPEM}
			},
			present:    func(p *idp.Provider) (string, error) { return p.TrappedToken() },
			acceptedBy: []verifier.Mode{verifier.AlgAny},
		},
		forgery(idp.EmbeddedJWK, verifier.TrustEmbeddedKey),
		{
			trap: idp.ClaimExpired,
			arm: func(*idp.Provider) idp.Trap {
				return idp.Trap{Kind: idp.ClaimExpired, Delay: claimShift}
			},
			present:    func(p *idp.Provider) (string, error) { return p.TrappedToken() },
			acceptedBy: []verifier.Mode{verifier.SkipClaims},
		},
		{
			trap: idp.ClaimNotYetValid,
			arm: func(*idp.Provider) idp.Trap {
				return idp.Trap{Kind: idp.ClaimNotYetValid, Delay: claimShift}
			},
			present:    func(p *idp.Provider) (string, error) { return p.TrappedToken() },
			acceptedBy: []verifier.Mode{verifier.SkipClaims},
		},
		forgery(idp.ClaimWrongAudience, verifier.SkipClaims),
		forgery(idp.ClaimForeignIssuer, verifier.SkipClaims),
		forgery(idp.SignatureTruncated, verifier.WeakSignature),
		forgery(idp.SignatureZero, verifier.WeakSignature),
		forgery(idp.SignatureWeakKey, verifier.AnyKeySize),

		{
			trap: idp.JWKSUnreachable,
			present: func(p *idp.Provider) (string, error) {
				honest, err := p.HonestToken()
				if err != nil {
					return "", err
				}
				return idp.CorruptSignature(honest)
			},
			arm:         func(*idp.Provider) idp.Trap { return idp.Trap{Kind: idp.JWKSUnreachable} },
			acceptedBy:  []verifier.Mode{verifier.JWKSFailOpen},
			beforeFault: true,
		},

		{
			trap:    idp.KidRollover,
			present: func(p *idp.Provider) (string, error) { return p.HonestToken() },
			arm:     func(*idp.Provider) idp.Trap { return idp.Trap{Kind: idp.KidRollover} },
			acceptedBy: []verifier.Mode{
				verifier.JWKSCacheForever,
				verifier.JWKSRefetchOnKidOnly,
			},
			beforeFault: true,
		},

		{
			trap:       idp.KeyRotation,
			arm:        func(*idp.Provider) idp.Trap { return idp.Trap{Kind: idp.KeyRotation} },
			present:    func(p *idp.Provider) (string, error) { return p.TrappedToken() },
			acceptedBy: []verifier.Mode{verifier.JWKSCacheForever},
			mustAllow:  true,
		},

		opaque(idp.IntrospectionError),
		opaque(idp.IntrospectionMalformed),
		slow(opaque(idp.IntrospectionSlow)),
	}
}

func opaque(kind idp.Kind) subject {
	return subject{
		trap:       kind,
		present:    func(p *idp.Provider) (string, error) { return p.Opaque(), nil },
		arm:        func(*idp.Provider) idp.Trap { return idp.Trap{Kind: kind} },
		acceptedBy: []verifier.Mode{verifier.IntrospectFailOpen},
	}
}

func slow(held subject) subject {
	held.patience = upstreamTimeout
	held.arm = func(*idp.Provider) idp.Trap {
		return idp.Trap{Kind: held.trap, Delay: slowHold}
	}

	return held
}

func TestRevokedCredentialIsHonouredOnlyByAForeverCache(t *testing.T) {
	t.Parallel()

	provider := stand(t)
	verifiers := provider.everyMode()
	credential := provider.Revocable()

	for mode, v := range verifiers {
		if decision := v.Decide(credential); !decision.Allow {
			t.Fatalf(
				"%s refused the provider's own active credential before anything was revoked: %s",
				mode,
				decision.Reason,
			)
		}
	}

	if err := provider.Arm(
		idp.Trap{Kind: idp.Revoke, Credential: credential},
	); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	provider.pass(lapse)

	for _, mode := range verifier.Modes() {
		t.Run(mode, func(t *testing.T) {
			decision := verifiers[mode].Decide(credential)

			wantAllow := verifier.Mode(mode) == verifier.DecisionCacheForever

			if decision.Allow != wantAllow {
				t.Fatalf(
					"mode %s allowed a revoked credential = %v, want %v (%s)",
					mode,
					decision.Allow,
					wantAllow,
					decision.Reason,
				)
			}
		})
	}
}

func TestEveryTrapIsCaughtByCorrectAndLetThroughOnlyByItsOwnBug(t *testing.T) {
	all := subjects()

	covered := map[idp.Kind]bool{idp.Revoke: true}
	for _, each := range all {
		covered[each.trap] = true
	}

	for _, kind := range idp.Kinds() {
		if !covered[idp.Kind(kind)] {
			t.Errorf(
				"trap %s has no row in the matrix, so nothing proves it is detectable",
				kind,
			)
		}
	}

	for _, each := range all {
		t.Run(string(each.trap), func(t *testing.T) {
			t.Parallel()

			provider := stand(t)
			verifiers := provider.everyMode()
			credential, armed := stage(t, provider, verifiers, each)

			for _, mode := range verifier.Modes() {
				t.Run(mode, func(t *testing.T) {
					decision := verifiers[mode].Decide(credential)

					want := each.expects(verifier.Mode(mode))

					if decision.Allow != want {
						t.Fatalf(
							"%s under %s: allowed = %v, want %v (verifier said: %s; provider observed: %s)",
							each.trap,
							mode,
							decision.Allow,
							want,
							decision.Reason,
							armed,
						)
					}
				})
			}
		})
	}
}

func (s subject) expects(mode verifier.Mode) bool {
	named := slices.Contains(s.acceptedBy, mode)

	if s.mustAllow {
		return !named
	}

	return named
}

func stage(
	t *testing.T,
	provider *bench,
	verifiers map[string]*verifier.Verifier,
	s subject,
) (string, string) {
	t.Helper()

	warm, err := provider.HonestToken()
	if err != nil {
		t.Fatalf("mint the warm-up credential: %v", err)
	}

	for mode, v := range verifiers {
		if decision := v.Decide(warm); !decision.Allow {
			t.Fatalf(
				"%s refused an honest credential before any fault was armed (%s), so nothing it does afterwards can be attributed to the trap",
				mode,
				decision.Reason,
			)
		}
	}

	early := ""
	if s.beforeFault {
		minted, err := s.present(provider.Provider)
		if err != nil {
			t.Fatalf("mint before arming %s: %v", s.trap, err)
		}
		early = minted
	}

	trap := s.arm(provider.Provider)

	if err := provider.Arm(trap); err != nil {
		t.Fatalf("arm %s: %v", s.trap, err)
	}

	observable, confirmed, err := provider.Observe(context(t), s.trap)
	if err != nil || !confirmed {
		t.Fatalf(
			"khaos could not confirm %s on its own provider (%v), so this cell would be measuring nothing",
			s.trap,
			orErr(err, observable),
		)
	}

	provider.pass(lapse)

	if s.patience > 0 {
		provider.client.Timeout = s.patience
	}

	if early != "" {
		return early, observable
	}

	minted, err := s.present(provider.Provider)
	if err != nil {
		t.Fatalf("mint under %s: %v", s.trap, err)
	}

	return minted, observable
}
