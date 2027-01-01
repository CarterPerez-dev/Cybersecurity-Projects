// ©AngelaMos | 2026
// delivery_test.go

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

	// From here up a port can be somebody else's although it binds. First come
	// the node ports of a Kubernetes on this machine, which takes every
	// connection to one to its own service, and then the ports Linux gives to
	// outgoing connections between freeAddress and the caller's own bind.
	portsEnd = 30000

	// More than one run of these tests takes.
	portsPerRun = 200
)

// portRange belongs to one run of these tests for as long as it holds the first
// port. Another run on the same machine finds that one taken and goes on.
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
