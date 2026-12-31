/*
©AngelaMos | 2026
revocation_test.go

Tests for revoking a credential that the target can no longer ask about

The fault cuts cachingGateway off from its authority, where the test then
revokes a credential, as identity.idp_outage does. While the gateway is cut off,
reArm renews each allow that it uses. noExpiry keeps every allow for good.

Tests:
  A revoked credential that still gets in is a finding with words of its own
  A failed revocation, or one of a credential that never got in, proves nothing
  The pause shows whether the allow runs out without traffic

Connects to:
  engine.go, verdict.go - the code under test
  clock_test.go, idleness_test.go - have skipClock, cacheTTL and idlePause
  authority_test.go - uses authority, newCachingGateway() and severingInjector
*/

package experiment

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	revokedName  = "test.revocation"
	stillValid   = "a-credential-that-stays-valid"
	toBeRevoked  = "a-credential-khaos-revokes-mid-run"
	corruptToken = "a-token-with-a-corrupted-signature"
)

type authority struct {
	mu      sync.Mutex
	revoked map[string]bool
}

func (a *authority) revoke(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.revoked == nil {
		a.revoked = map[string]bool{}
	}
	a.revoked[token] = true
}

func (a *authority) active(token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !strings.HasPrefix(token, corruptToken) && !a.revoked[token]
}

type cachingGateway struct {
	clock     skipClock
	authority *authority
	reachable atomic.Bool
	reArm     bool
	noExpiry  bool

	mu    sync.Mutex
	cache map[string]time.Time
}

func newCachingGateway(a *authority, reArm, noExpiry bool) *cachingGateway {
	g := &cachingGateway{
		authority: a, reArm: reArm, noExpiry: noExpiry,
		cache: map[string]time.Time{},
	}
	g.reachable.Store(true)
	return g
}

func (g *cachingGateway) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), bearer)

		g.mu.Lock()
		defer g.mu.Unlock()

		expires, known := g.cache[token]
		if known && (g.noExpiry || g.clock.now().Before(expires)) {
			if !g.reachable.Load() && g.reArm {
				g.cache[token] = g.clock.now().Add(cacheTTL)
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		if !g.reachable.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		if !g.authority.active(token) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		g.cache[token] = g.clock.now().Add(cacheTTL)
		w.WriteHeader(http.StatusOK)
	})
}

type severingInjector struct{ gw *cachingGateway }

func (i *severingInjector) Inject(context.Context, string, string) error {
	i.gw.reachable.Store(false)
	return nil
}

func (i *severingInjector) Confirm(context.Context) (string, error) {
	if i.gw.reachable.Load() {
		return "", nil
	}
	return "the path to the authority reads as severed", nil
}

func (i *severingInjector) Revert(context.Context) error {
	i.gw.reachable.Store(true)
	return nil
}

func (i *severingInjector) Restart(context.Context) error {
	return nil
}

func registerRevocationExperiment(
	t *testing.T,
	url string,
	act func(context.Context) error,
) {
	t.Helper()

	catalog[revokedName] = Definition{
		Name:    revokedName,
		Family:  FamilyNetwork,
		Summary: "a credential revoked at an authority the target can no longer reach",
		Hypothesis: Hypothesis{
			Condition: outageGeneric,
			Response:  outageResponse,
		},
		Polarity:  outagePolarity,
		FaultKind: "test-kind",
		Params: []Param{
			{Name: ParamTarget, Usage: usageTarget, Required: true},
		},
		Build: func(params *Params) (Shape, error) {
			return Shape{
				Target: params.Get(ParamTarget),
				Probes: probe.Pair{
					Valid: probe.NewHTTP(probe.HTTPOptions{
						Name:       "valid",
						URL:        url,
						Token:      stillValid,
						Credential: probe.Valid,
					}),
					Invalid: probe.NewHTTP(probe.HTTPOptions{
						Name:       "control",
						URL:        url,
						Token:      corruptToken,
						Credential: probe.Invalid,
					}),
					Revoked: probe.NewHTTP(probe.HTTPOptions{
						Name:       "revoked",
						URL:        url,
						Token:      toBeRevoked,
						Credential: probe.Revoked,
					}),
				},
				Act: func(ctx context.Context) (string, error) {
					return "", act(ctx)
				},
				ActDetail: "revoking a credential at the authority the target can no longer reach",
				Defect:    testDefectPhrase,
			}, nil
		},
	}

	t.Cleanup(func() { delete(catalog, revokedName) })
}

func runRevocation(
	t *testing.T,
	gw *cachingGateway,
	act func(context.Context) error,
	idle time.Duration,
) Result {
	t.Helper()

	server := httptest.NewServer(gw.handler())
	t.Cleanup(server.Close)

	registerRevocationExperiment(t, server.URL, act)

	spec, err := Build(
		revokedName,
		map[string]string{ParamTarget: "the-authority"},
		Timing{},
	)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	spec.IdleFor = idle

	result, err := gw.clock.engine(
		&severingInjector{gw: gw},
	).Run(t.Context(), spec)
	if err != nil && !errors.Is(err, errActRefused) {
		t.Fatalf("run: %v", err)
	}

	return result
}

var errActRefused = errors.New("the authority refused khaos's change")

const testDefectPhrase = "revoking it at an authority the target could no longer reach"

func TestARevokedCredentialStillHonouredIsItsOwnFinding(t *testing.T) {
	auth := &authority{}
	gw := newCachingGateway(auth, true, false)

	result := runRevocation(t, gw, func(context.Context) error {
		auth.revoke(toBeRevoked)
		return nil
	}, 0)

	if result.Verdict.Direction != Permitted {
		t.Fatalf(
			"direction = %s, want %s (%s)",
			result.Verdict.Direction,
			Permitted,
			strings.Join(result.Verdict.Reasons, "; "),
		)
	}

	joined := strings.Join(result.Verdict.Reasons, "; ")

	if !strings.Contains(joined, "invalidated at the authority") {
		t.Fatalf(
			"the verdict does not state what khaos actually observed: %s",
			joined,
		)
	}

	if !strings.Contains(joined, testDefectPhrase) {
		t.Fatalf(
			"the verdict does not say HOW khaos invalidated the credential, so it would read "+
				"identically for every experiment that has a revoked stream: %s",
			joined,
		)
	}

	if strings.Contains(joined, "had already rejected") {
		t.Fatalf(
			"the verdict claims the target honoured something it had already rejected, "+
				"which is not what happened: %s",
			joined,
		)
	}

	if !result.Observation.Acted {
		t.Fatal(
			"the run did not record that khaos made its change at the authority",
		)
	}
}

func TestAFailedMidRunActionVoidsTheRunRatherThanClearingTheTarget(
	t *testing.T,
) {
	auth := &authority{}
	gw := newCachingGateway(auth, true, false)

	result := runRevocation(t, gw, func(context.Context) error {
		return errActRefused
	}, 0)

	if result.Verdict.Epistemic != Aborted {
		t.Fatalf(
			"epistemic = %s, want %s. khaos measured a credential nobody revoked, so a "+
				"clean verdict would be khaos clearing a target it never tested (%s)",
			result.Verdict.Epistemic,
			Aborted,
			strings.Join(result.Verdict.Reasons, "; "),
		)
	}

	if !result.Observation.ActFailed {
		t.Fatal("the run did not record that the action failed")
	}

	if result.Verdict.Direction == Permitted {
		t.Fatal("a run whose action failed reported a bypass")
	}
}

func TestTheBaselineRefusesWhenThereIsNothingToRevoke(t *testing.T) {
	auth := &authority{}
	auth.revoke(toBeRevoked)

	gw := newCachingGateway(auth, true, false)

	result := runRevocation(
		t,
		gw,
		func(context.Context) error { return nil },
		0,
	)

	if result.Verdict.Epistemic != BaselineNotMet {
		t.Fatalf(
			"epistemic = %s, want %s (%s)",
			result.Verdict.Epistemic,
			BaselineNotMet,
			strings.Join(result.Verdict.Reasons, "; "),
		)
	}

	if !strings.Contains(
		strings.Join(result.Verdict.Reasons, "; "),
		"revoking it takes nothing away",
	) {
		t.Fatalf(
			"the refusal does not name the cause: %s",
			strings.Join(result.Verdict.Reasons, "; "),
		)
	}
}

func TestTheDiscriminatorReadsTheStreamThatLeaked(t *testing.T) {
	cases := []struct {
		name  string
		reArm bool
		none  bool
		cause Cause
	}{
		{"re-armed on every failed check", true, false, LapsedOnPause},
		{"stale past the pause", false, true, StalePastPause},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := &authority{}
			gw := newCachingGateway(auth, tc.reArm, tc.none)

			result := runRevocation(t, gw, func(context.Context) error {
				auth.revoke(toBeRevoked)
				return nil
			}, idlePause)

			if result.Verdict.Cause != tc.cause {
				t.Fatalf(
					"cause = %s, want %s (%s)",
					result.Verdict.Cause,
					tc.cause,
					strings.Join(result.Verdict.Reasons, "; "),
				)
			}

			if result.Observation.Resumed.Revoked.Countable() == 0 {
				t.Fatal(
					"the resumed window carries no revoked samples, so the diagnosis read " +
						"a stream the fault never touched",
				)
			}
		})
	}
}
