/*
©AngelaMos | 2026
lifetime_test.go

Tests for dns.ttl_zero and dns.ttl_long against khaos's own resolver

nameCache is the DNS cache of the target. It keeps an answer for as long as it
may, for 3 seconds, for an hour or not at all. A lookup asks for AAAA and A, as
libc and Go do, and the resolver counts only the A query.

Tests:
  The report says what the target did with the lifetime that khaos served
  A target without a cache makes the run unsupported
  One that never asks again makes it void, and --fault-for is the advice
  No other DNS experiment changes the lifetime before the fault

Connects to:
  lifetime.go, dnstier.go, verdict.go - the code under test
  resolver.go, client.go (dnsrv) - the resolver, and how khaos controls it
  clock_test.go - has the clock that the cache and the engine share
  delivery_test.go, params_test.go - have authorityFault and fill()
*/

package experiment

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
)

const (
	namedDependency = "dependency.khaos.test."
	untouchedName   = "control.khaos.test."
	fromLoopback    = "127.0.0.1"
)

type nameCache struct {
	clock    skipClock
	resolver string
	keeps    func(served time.Duration) time.Duration

	mu      sync.Mutex
	expires time.Time
}

func (c *nameCache) find() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.clock.now().Before(c.expires) {
		return nil
	}

	for _, family := range []uint16{dns.TypeAAAA, dns.TypeA} {
		question := new(dns.Msg)
		question.SetQuestion(namedDependency, family)
		reply, err := dns.Exchange(question, c.resolver)
		if err != nil {
			return err
		}
		for _, record := range reply.Answer {
			if _, found := record.(*dns.A); found {
				c.expires = c.clock.now().Add(c.keeps(
					time.Duration(record.Header().Ttl) * time.Second,
				))

				return nil
			}
		}
	}

	return errors.New("the dependency has no address")
}

func runLifetime(
	t *testing.T,
	name string,
	keeps func(served time.Duration) time.Duration,
) Result {
	t.Helper()

	resolver, err := dnsrv.New(dnsrv.Config{
		Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Nonce: "nonce",
		Control: untouchedName,
		Zone: map[string]string{
			namedDependency: "10.77.77.7", untouchedName: "10.77.77.7",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		resolver.Serve(), resolver.ServeControl("127.0.0.1:0"),
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.Shutdown() })

	client := dnsrv.NewClient(
		resolver.Addr(), "http://"+resolver.ControlAddr(), "nonce",
		untouchedName,
	)

	cache := &nameCache{resolver: resolver.Addr(), keeps: keeps}
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch {
			case cache.find() != nil:
				w.WriteHeader(http.StatusForbidden)
			case r.Header.Get("Authorization") != bearer+goodToken:
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(service.Close)

	run, err := Build(name, map[string]string{
		ParamTarget: "shop-api", ParamURL: service.URL,
		ParamToken: goodToken, ParamDNSHost: namedDependency,
		ParamResolverNetwork: "shop",
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Prepare(t.Context(), *run.DNSTrap); err != nil {
		t.Fatal(err)
	}
	run.Consulted = func() (int64, error) {
		return client.Queries(t.Context(), fromLoopback, namedDependency)
	}

	result, err := cache.clock.engine(authorityFault{
		arm: func() error {
			_, err := client.Arm(t.Context(), *run.DNSTrap)
			return err
		},
		observe: func(context.Context) (string, bool, error) {
			return client.Observe(*run.DNSTrap)
		},
		disarm: resolver.Disarm,
	}).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestALifetimeExperimentSaysWhatTheTargetDidWithTheLifetime(
	t *testing.T,
) {
	honours := func(served time.Duration) time.Duration { return served }
	itsOwn := func(time.Duration) time.Duration { return 3 * time.Second }
	nothing := func(time.Duration) time.Duration { return 0 }
	forever := func(time.Duration) time.Duration { return time.Hour }

	for name, each := range map[string]struct {
		experiment string
		keeps      func(time.Duration) time.Duration
		want       Epistemic
		says       string
	}{
		"zero, honoured": {
			NameDNSTTLZero, honours, Passed, "it does honour that",
		},
		"zero, ignored": {
			NameDNSTTLZero, itsOwn, Passed, "for a time of its own",
		},
		"zero, no cache": {
			NameDNSTTLZero, nothing, Unsupported, "keeps no answer",
		},
		"zero, never asked again": {
			NameDNSTTLZero, forever, Aborted, "--fault-for",
		},
		"a week, honoured": {
			NameDNSTTLLong, honours, Passed, "did not ask again",
		},
		"a week, ignored": {
			NameDNSTTLLong, itsOwn, Passed, "does not keep one that long",
		},
		"a week, no cache": {
			NameDNSTTLLong, nothing, Unsupported, "keeps no answer",
		},
		"a week, never asked again": {
			NameDNSTTLLong, forever, Aborted, "--fault-for",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := runLifetime(t, each.experiment, each.keeps)

			if result.Verdict.Epistemic != each.want ||
				result.Verdict.Defect {
				t.Fatalf(
					"%s / %s after %d and %d lookups, want %s: %v",
					result.Verdict.Epistemic, result.Verdict.Direction,
					result.Observation.Consulted,
					result.Observation.Delivered, each.want,
					result.Verdict.Reasons,
				)
			}
			if !hasReason(result.Verdict, each.says) {
				t.Errorf(
					"nothing says %q: %s", each.says,
					strings.Join(result.Verdict.Reasons, "\n"),
				)
			}
		})
	}
}

func TestOnlyTheLifetimeExperimentsChangeWhatTheBaselineServes(t *testing.T) {
	for _, name := range DNSNames() {
		definition, err := Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		run, err := Build(name, fill(definition.Params), Timing{})
		if err != nil {
			t.Fatal(err)
		}

		about := name == NameDNSTTLZero || name == NameDNSTTLLong
		if (run.DNSTrap.HonestTTL == dnsrv.ShortTTL) != about ||
			(run.Lifetime != nil) != about {
			t.Errorf(
				"%s: baseline lifetime %d, reads lifetimes %v",
				name, run.DNSTrap.HonestTTL, run.Lifetime != nil,
			)
		}
	}
}
