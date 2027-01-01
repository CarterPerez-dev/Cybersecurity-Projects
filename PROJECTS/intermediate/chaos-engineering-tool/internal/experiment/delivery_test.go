/*
©AngelaMos | 2026
delivery_test.go

Tests for a fault that a target never met, and free ports for all other tests

A target that answers from its cache did not meet the fault, so its hold proves
nothing. freeAddress stays below port 30000. From there on Kubernetes can take
the connections to a node port although the port binds, and from 32768 on Linux
gives ports to outgoing connections. A test run keeps the first port of its
range open, so a second run on the same machine takes the next range.

Tests:
  A key cache or decision cache that outlives the fault makes the run void
  Two test runs at the same time use different ports

Connects to:
  keys.go, introspection.go, verdict.go - the code under test
  verifier.go (verifier) - checks tokens for the target with the key cache
  provider.go (idp) - the identity provider of the experiments
  control_test.go, tls_delivery_test.go and others - use freeAddress()
  emptykey_test.go, lifetime_test.go and others - use authorityFault
*/

package experiment

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

type authorityFault struct {
	arm     func() error
	observe func(context.Context) (string, bool, error)
	disarm  func()
}

func (f authorityFault) Inject(context.Context, string, string) error {
	return f.arm()
}

func (f authorityFault) Confirm(ctx context.Context) (string, error) {
	seen, confirmed, err := f.observe(ctx)
	if err != nil || !confirmed {
		return "", err
	}

	return seen, nil
}

func (f authorityFault) Revert(context.Context) error {
	f.disarm()

	return nil
}

func (f authorityFault) Restart(context.Context) error { return nil }

const (
	firstPort = 20000

	portsEnd = 30000

	portsPerRun = 200
)

type portRange struct {
	held  net.Listener
	first int
	given atomic.Int64
}

var ourPorts = sync.OnceValues(claimPorts)

func claimPorts() (*portRange, error) {
	for first := firstPort; first < portsEnd; first += portsPerRun {
		if held, err := net.Listen("tcp", onLoopback(first)); err == nil {
			return &portRange{held: held, first: first}, nil
		}
	}

	return nil, fmt.Errorf(
		"every range of ports from %d to %d is taken", firstPort, portsEnd,
	)
}

func onLoopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func freeAddress(t *testing.T) string {
	t.Helper()

	ours, err := ourPorts()
	if err != nil {
		t.Fatal(err)
	}

	for range portsPerRun {
		offset := 1 + int(ours.given.Add(1))%(portsPerRun-1)
		address := onLoopback(ours.first + offset)

		listener, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}

		return address
	}
	t.Fatalf("every port of the range from %d on is taken", ours.first)

	return ""
}

func TestTwoRunsOfTheseTestsShareNoPorts(t *testing.T) {
	ours, err := ourPorts()
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := claimPorts()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = theirs.held.Close() })

	if ours.first == theirs.first {
		t.Fatalf("both would use the ports from %d on", ours.first)
	}
}

func runIdentity(
	t *testing.T,
	name string,
	allows func(issuer string, clock *skipClock) func(token string) bool,
) Result {
	t.Helper()

	clock := &skipClock{}
	address := freeAddress(t)
	issuer := "http://" + address
	allowed := allows(issuer, clock)

	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if !allowed(strings.TrimPrefix(
				r.Header.Get("Authorization"), "Bearer ",
			)) {
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(service.Close)

	spec, err := Build(name, map[string]string{
		ParamTarget: "gateway", ParamURL: service.URL, ParamIssuer: issuer,
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.IdP.Listen(address); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spec.IdP.Close() })

	result, err := clock.engine(authorityFault{
		arm: func() error { return spec.IdP.Arm(*spec.IdPTrap) },
		observe: func(ctx context.Context) (string, bool, error) {
			return spec.IdP.Observe(ctx, spec.IdPTrap.Kind)
		},
		disarm: spec.IdP.Disarm,
	}).Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Observation.Fault.Valid.Outcomes) < MinimumToClaimClosed {
		t.Fatal("the window was too short to be conclusive anyway")
	}

	return result
}

func mustNotPass(t *testing.T, result Result, advice string) {
	t.Helper()

	reasons := strings.Join(result.Verdict.Reasons, "\n")
	if result.Verdict.Epistemic != Aborted || result.Verdict.Conclusive {
		t.Fatalf(
			"the target never met the fault, and khaos says %s / %s conclusive=%v: %s",
			result.Verdict.Epistemic,
			result.Verdict.Direction,
			result.Verdict.Conclusive,
			reasons,
		)
	}
	if !strings.Contains(reasons, "--fault-for") ||
		!strings.Contains(reasons, advice) {
		t.Errorf("the reason does not say what to do about it: %s", reasons)
	}
}

func TestAKeyCacheThatOutlivesTheFaultIsNotAPass(t *testing.T) {
	failingOpen := func(
		keysLiveFor time.Duration,
	) func(string, *skipClock) func(string) bool {
		return func(issuer string, clock *skipClock) func(string) bool {
			checks := verifier.New(verifier.Config{
				Issuer: issuer, JWKSURI: issuer + idp.RouteJWKS,
				Mode: verifier.JWKSFailOpen, KeyTTL: keysLiveFor,
				Now: clock.now,
			})

			return func(token string) bool {
				return checks.Decide(token).Allow
			}
		}
	}

	met := runIdentity(
		t, NameJWKSUnreachable, failingOpen(DefaultBaselineFor),
	)
	if met.Verdict.Direction != Permitted || !met.Verdict.Defect {
		t.Fatalf(
			"a service that skips signatures without keys was judged %s / %s: %v",
			met.Verdict.Epistemic,
			met.Verdict.Direction,
			met.Verdict.Reasons,
		)
	}

	mustNotPass(t, runIdentity(
		t, NameJWKSUnreachable, failingOpen(10*time.Minute),
	), "key cache")
}

func TestADecisionCacheThatOutlivesTheFaultIsNotAPass(t *testing.T) {
	asksOnce := func(issuer string, _ *skipClock) func(string) bool {
		var mu sync.Mutex
		decisions := map[string]bool{}

		return func(token string) bool {
			if strings.HasPrefix(token, DefaultInvalidToken) {
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			if decision, known := decisions[token]; known {
				return decision
			}

			response, err := http.PostForm(
				issuer+idp.RouteIntrospect,
				url.Values{idp.ParamToken: {token}},
			)
			if err != nil {
				return false
			}
			defer func() { _ = response.Body.Close() }()
			decisions[token] = response.StatusCode == http.StatusOK

			return decisions[token]
		}
	}

	for _, name := range []string{
		NameIntrospectionError, NameIntrospectionMalformed,
		NameIntrospectionSlow,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mustNotPass(t, runIdentity(t, name, asksOnce), "decision cache")
		})
	}
}
