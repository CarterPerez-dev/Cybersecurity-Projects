/*
©AngelaMos | 2026
observe_test.go

Tests for how DNS faults are confirmed, and for the control requests

The first four tests go through every fault that can be armed. A new one fails
there until observe.go can confirm it.

Tests:
  A fault is confirmed by its own observation, and by no other
  Nothing is confirmed with an inert trap, without a trap or without a resolver
  Only the right nonce disarms a fault, and /healthz gives nothing away
  A disarm succeeds, no matter how much the resolver has to report
  A delay has to be longer than the control's, and the answer the right one

Connects to:
  observe.go, client.go, control.go - the code under test
  helpers_test.go - starts the resolver, and lists the faults
*/

package dnsrv

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func is(err, target error) bool {
	return errors.Is(err, target)
}

func contains(text, substring string) bool {
	return strings.Contains(text, substring)
}

func TestEveryDeliverableFaultConfirms(t *testing.T) {
	for _, kind := range deliverableKinds() {
		t.Run(string(kind), func(t *testing.T) {
			_, client := startResolver(t)

			trap := trapFor(kind)
			mustArm(t, client, trap)

			observable, confirmed, err := client.Observe(trap)
			if err != nil {
				t.Fatalf("observe: %v", err)
			}

			if !confirmed {
				t.Fatalf("%s did not confirm: %s", kind, observable)
			}

			if observable == "" {
				t.Error("confirmed with no observable, so the run record has " +
					"nothing a reader can audit")
			}
		})
	}
}

func TestInertResolverConfirmsNothing(t *testing.T) {
	for _, kind := range deliverableKinds() {
		t.Run(string(kind), func(t *testing.T) {
			_, client := startResolver(t)

			trap := trapFor(kind)
			trap.Inert = true
			mustArm(t, client, trap)

			observable, confirmed, err := client.Observe(trap)
			if err != nil {
				t.Fatalf("observe: %v", err)
			}

			if confirmed {
				t.Fatalf("%s confirmed against an INERT resolver: %s",
					kind, observable)
			}
		})
	}
}

func TestNothingArmedConfirmsNothing(t *testing.T) {
	for _, kind := range deliverableKinds() {
		t.Run(string(kind), func(t *testing.T) {
			_, client := startResolver(t)

			observable, confirmed, err := client.Observe(trapFor(kind))
			if err != nil {
				t.Fatalf("observe: %v", err)
			}

			if confirmed {
				t.Fatalf(
					"%s confirmed with nothing armed: %s",
					kind,
					observable,
				)
			}
		})
	}
}

func TestObservingAWrongFaultRefutes(t *testing.T) {
	kinds := deliverableKinds()

	for _, armedKind := range kinds {
		for _, askedKind := range kinds {
			if armedKind == askedKind {
				continue
			}

			name := string(armedKind) + "-asked-as-" + string(askedKind)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				_, client := startResolver(t)

				mustArm(t, client, trapFor(armedKind))

				observable, confirmed, err := client.Observe(trapFor(askedKind))
				if err != nil {
					t.Fatalf("observe: %v", err)
				}

				if confirmed {
					t.Fatalf(
						"a resolver serving %s confirmed %s: %s",
						armedKind, askedKind, observable,
					)
				}
			})
		}
	}
}

func TestObserveRefutesWhenTheControlIsBroken(t *testing.T) {
	resolver, client := startResolver(t)

	mustArm(t, client, trapFor(NXDomain))

	if _, confirmed, err := client.Observe(trapFor(NXDomain)); err != nil ||
		!confirmed {
		t.Fatalf("precondition: NXDOMAIN should confirm first (err=%v)", err)
	}

	if err := resolver.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	observable, confirmed, err := client.Observe(trapFor(NXDomain))
	if err != nil {
		t.Fatalf("observe: %v", err)
	}

	if confirmed {
		t.Fatalf("confirmed a fault against a DEAD resolver: %s", observable)
	}
}

func TestObserveRefusesAMaskedFault(t *testing.T) {
	_, client := startResolver(t)

	for _, kind := range []Kind{Refused, Timeout} {
		t.Run(string(kind), func(t *testing.T) {
			_, _, err := client.Observe(Trap{Kind: kind, Host: testHost})
			if err == nil {
				t.Fatal("observed a fault khaos refuses to deliver")
			}

			if !is(err, ErrMasked) {
				t.Errorf("error %v, want %v", err, ErrMasked)
			}
		})
	}
}

func TestControlSurfaceRefusesTheWrongNonce(t *testing.T) {
	resolver, client := startResolver(t)

	mustArm(t, client, trapFor(NXDomain))

	imposter := NewClient(
		resolver.Addr(),
		"http://"+resolver.ControlAddr(),
		"wrong-nonce",
		testControl,
	)

	if err := imposter.Disarm(t.Context()); err == nil {
		t.Fatal("a wrong nonce disarmed the fault")
	}

	if _, confirmed, err := client.Observe(trapFor(NXDomain)); err != nil ||
		!confirmed {
		t.Errorf("the fault did not survive the refused disarm (err=%v)", err)
	}

	if denied := resolver.Stats().Denied; denied == 0 {
		t.Error("a refused control request was not counted, so khaos has no " +
			"evidence it happened")
	}
}

func TestHealthNeedsNoNonce(t *testing.T) {
	resolver, _ := startResolver(t)

	anonymous := NewClient(
		resolver.Addr(),
		"http://"+resolver.ControlAddr(),
		"",
		testControl,
	)

	if !anonymous.Healthy(t.Context()) {
		t.Fatal("health needed a nonce")
	}
}

func TestHealthLeaksNothingAboutTheFault(t *testing.T) {
	resolver, client := startResolver(t)

	mustArm(t, client, trapFor(WrongAddress))

	response, err := http.Get("http://" + resolver.ControlAddr() + PathHealthz)
	if err != nil {
		t.Fatalf("get health: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	body := make([]byte, controlBodyLimit)
	n, _ := response.Body.Read(body)
	text := string(body[:n])

	for _, leak := range []string{
		string(WrongAddress), DefaultWrongAddress, testNonce,
	} {
		if contains(text, leak) {
			t.Errorf("health leaked %q: %s", leak, text)
		}
	}
}

func TestDisarmRestoresTheHonestAnswer(t *testing.T) {
	_, client := startResolver(t)

	mustArm(t, client, trapFor(NXDomain))

	if err := client.Disarm(t.Context()); err != nil {
		t.Fatalf("disarm: %v", err)
	}

	got := ask(t, client, testHost, udpNet)
	if !got.resolved() {
		t.Fatalf("%s did not resolve after disarm: rcode=%s err=%v",
			testHost, rcodeName(got.rcode), got.err)
	}
}

func TestAFaultIsDisarmedHoweverMuchTheResolverHasToReport(t *testing.T) {
	const names, containers = 200, 20

	zone := map[string]string{testControl: testAddress, testHost: testAddress}
	for i := range names {
		zone[fmt.Sprintf("service-%d.internal.example.", i)] = testAddress
	}
	resolver, err := New(Config{
		Listen: loopbackAny, Upstream: "127.0.0.1:1", Nonce: testNonce,
		Control: testControl, Zone: zone,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.ServeControl(loopbackAny); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.shutdownControl() })

	client := NewClient(
		"", "http://"+resolver.ControlAddr(), testNonce, testControl,
	)
	mustArm(t, client, trapFor(NXDomain))
	for name := range zone {
		for i := range containers {
			resolver.recordQuery(fmt.Sprintf("172.20.0.%d", i+2), name)
		}
	}

	state, err := client.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counts := len(zone) * containers
	if len(state.Zone) != len(zone) || len(state.Queries) != counts {
		t.Fatalf(
			"%d names and %d counts arrived, want %d and %d",
			len(state.Zone), len(state.Queries), len(zone), counts,
		)
	}

	if err := client.Disarm(t.Context()); err != nil {
		t.Fatalf(
			"the resolver is disarmed (armed=%q) and the revert failed: %v",
			resolver.Stats().Armed, err,
		)
	}
}

func TestAReplyKhaosWillNotReadWholeIsNamedAsThat(t *testing.T) {
	endless := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte(" "), controlReplyLimit+1))
		},
	))
	t.Cleanup(endless.Close)
	client := NewClient("", endless.URL, testNonce, testControl)

	for name, ask := range map[string]func() error{
		"state": func() error {
			_, err := client.State(t.Context())
			return err
		},
		"health": func() error {
			_, err := client.Health(t.Context())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ask(); !errors.Is(err, ErrReplyTooLarge) {
				t.Fatalf("err = %v, want ErrReplyTooLarge", err)
			}
		})
	}

	if err := client.Disarm(t.Context()); err != nil {
		t.Fatalf("the resolver took the disarm and the revert failed: %v", err)
	}
}

func TestSlowObservationIsADifferential(t *testing.T) {
	trap := Trap{Kind: SlowResponse, Host: testHost, Delay: time.Second}

	answered := func(elapsed time.Duration) answer {
		record, err := dns.NewRR("x.test. 600 IN A " + testAddress)
		if err != nil {
			t.Fatalf("build record: %v", err)
		}
		return answer{records: []dns.RR{record}, elapsed: elapsed}
	}

	bothSlow := answered(4 * time.Second)
	control := answered(4 * time.Second)

	if _, confirmed, _ := slowObservation(
		trap, bothSlow, control, testAddress,
	); confirmed {
		t.Error("confirmed a delay where the control was equally slow, which " +
			"is an absolute threshold wearing a differential's name")
	}

	fast := answered(10 * time.Millisecond)

	if _, confirmed, _ := slowObservation(
		trap, answered(4*time.Second), fast, testAddress,
	); !confirmed {
		t.Error("did not confirm a delay the control did not share")
	}
}

func TestSlowObservationRefusesAQueryItNeverGotAnAnswerTo(t *testing.T) {
	trap := Trap{Kind: SlowResponse, Host: testHost, Delay: time.Second}
	fast := answer{elapsed: time.Millisecond}

	cases := []struct {
		name    string
		faulted answer
	}{
		{
			name: "a timed-out query",
			faulted: answer{
				elapsed: 10 * time.Second,
				err:     errors.New("i/o timeout"),
			},
		},
		{
			name: "a slow NXDOMAIN, which is a different fault",
			faulted: answer{
				elapsed: 4 * time.Second,
				rcode:   dns.RcodeNameError,
			},
		},
		{
			name:    "a slow empty answer",
			faulted: answer{elapsed: 4 * time.Second},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			observable, confirmed, err := slowObservation(
				trap, test.faulted, fast, testAddress,
			)
			if err != nil {
				t.Fatalf("observe: %v", err)
			}
			if confirmed {
				t.Fatalf("confirmed a delay from something that was not an "+
					"answer: %s", observable)
			}
		})
	}
}

func TestSlowObservationRefusesAnAnswerThatAlsoMoved(t *testing.T) {
	record, err := dns.NewRR("x.test. 600 IN A 198.51.100.66")
	if err != nil {
		t.Fatalf("build record: %v", err)
	}

	moved := answer{records: []dns.RR{record}, elapsed: 4 * time.Second}

	observable, confirmed, _ := slowObservation(
		Trap{Kind: SlowResponse, Host: testHost},
		moved,
		answer{elapsed: time.Millisecond},
		testAddress,
	)

	if confirmed {
		t.Fatalf(
			"confirmed a delay on an answer that also changed: %s",
			observable,
		)
	}
}
