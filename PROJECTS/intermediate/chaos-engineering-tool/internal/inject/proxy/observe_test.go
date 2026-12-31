/*
©AngelaMos | 2026
observe_test.go

Tests for confirming a fault, and above all for not confirming one

The inert switch makes the proxy forward normally although a fault is armed, so
a check that always says yes fails here. respond() answers like Redis 7.4 and 8,
which close without a byte if a request is not in their protocol. testDelay is 2
seconds, so that the tenth that may be missing from it covers a slow machine.

Tests:
  Every fault is confirmed, also over RESP, but not after Disarm
  An armed fault that does not happen is never confirmed
  A dependency that is slow, silent or unreachable is not taken for a fault
  A closed proxy, another fault or nothing armed is an error
  A cut needs a longer answer, and a slow close a dependency that closes
  Confirming stops when it is cancelled, and is counted as khaos's own traffic

Connects to:
  observe.go, proxy.go - the code under test
  proxy_test.go - has through() and loopback, and uses testDelay
*/

package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testDelay = 2 * time.Second

func armable() []Fault {
	return []Fault{
		{Kind: Hang},
		{Kind: Reset},
		{Kind: EOF},
		{Kind: Latency, Delay: testDelay},
		{Kind: Partial, Bytes: 9},
		{Kind: SlowClose, Delay: testDelay},
	}
}

func TestObserveRefusesToConfirmWhenNothingIsArmed(t *testing.T) {
	p := through(t)

	method, confirmed, err := p.Observe(context.Background(), "")

	if confirmed {
		t.Fatalf("a pass-through proxy confirmed a fault (%q)", method)
	}

	if !errors.Is(err, ErrNothingArmed) {
		t.Fatalf("err = %v, want ErrNothingArmed", err)
	}
}

func TestObserveConfirmsEveryFaultAndStopsAfterTheRevert(t *testing.T) {
	if len(armable()) != len(Kinds()) {
		t.Fatalf(
			"this test covers %d faults but %d are registered",
			len(armable()),
			len(Kinds()),
		)
	}

	for _, fault := range armable() {
		t.Run(string(fault.Kind), func(t *testing.T) {
			t.Parallel()

			p := through(t)

			if err := p.Arm(fault); err != nil {
				t.Fatalf("arm: %v", err)
			}

			method, confirmed, err := p.Observe(
				context.Background(),
				fault.Kind,
			)
			if err != nil {
				t.Fatalf("observe: %v", err)
			}
			if !confirmed {
				t.Fatalf(
					"%s was armed and the proxy could not observe it; a fault khaos "+
						"cannot confirm voids the run",
					fault.Kind,
				)
			}
			if method == "" {
				t.Fatal(
					"the confirmation reported no method, so the run record cannot say how",
				)
			}

			p.Disarm()

			if _, confirmed, _ := p.Observe(
				context.Background(),
				"",
			); confirmed {
				t.Fatalf("%s still confirmed after the revert", fault.Kind)
			}
		})
	}
}

func TestObserveRefusesAFaultThatIsArmedButDoesNotHappen(t *testing.T) {
	for _, fault := range armable() {
		t.Run(string(fault.Kind), func(t *testing.T) {
			p := through(t)

			if err := p.Arm(fault); err != nil {
				t.Fatalf("arm: %v", err)
			}

			p.inert.Store(true)

			method, confirmed, _ := p.Observe(context.Background(), fault.Kind)

			if confirmed {
				t.Fatalf(
					"%s was confirmed (%q) while the proxy forwarded normally. The oracle "+
						"cannot tell an applied fault from an unapplied one, so a run would record "+
						"that the fault landed, the probes would see a healthy dependency, and the "+
						"verdict would be a clean survival",
					fault.Kind,
					method,
				)
			}
		})
	}
}

func TestASlowDependencyDoesNotConfirmAFaultThatIsNotHappening(t *testing.T) {
	const dependencyDelay = observeGrace / 2

	slow := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(dependencyDelay)
			_, _ = io.WriteString(w, body)
		}),
	)
	t.Cleanup(slow.Close)

	for _, fault := range []Fault{
		{Kind: Hang},
		{Kind: Latency, Delay: dependencyDelay},
	} {
		t.Run(string(fault.Kind), func(t *testing.T) {
			t.Parallel()

			p, err := Open(
				loopback,
				strings.TrimPrefix(slow.URL, "http://"),
				"",
			)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = p.Close() }()

			if err := p.Arm(fault); err != nil {
				t.Fatalf("arm: %v", err)
			}

			p.inert.Store(true)

			_, confirmed, _ := p.Observe(context.Background(), fault.Kind)

			if confirmed {
				t.Fatalf(
					"a dependency that takes %s to answer confirmed %s while the proxy "+
						"forwarded it untouched; khaos would credit itself for someone else's "+
						"slowness",
					dependencyDelay,
					fault.Kind,
				)
			}
		})
	}
}

func TestAnUnreachableDependencyCannotConfirmAnything(t *testing.T) {
	p, err := Open(loopback, "127.0.0.1:1", "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = p.Close() }()

	for _, fault := range armable() {
		t.Run(string(fault.Kind), func(t *testing.T) {
			if err := p.Arm(fault); err != nil {
				t.Fatalf("arm: %v", err)
			}

			_, confirmed, err := p.Observe(context.Background(), fault.Kind)

			if confirmed {
				t.Fatalf(
					"%s was confirmed against a dependency khaos cannot reach",
					fault.Kind,
				)
			}

			if !errors.Is(err, ErrDependencyUnreachable) {
				t.Fatalf(
					"err = %v, want ErrDependencyUnreachable so the operator learns why "+
						"the run is void",
					err,
				)
			}
		})
	}
}

func TestAClosedProxyDoesNotConfirmItsFault(t *testing.T) {
	p := through(t)

	if err := p.Arm(Fault{Kind: Reset}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	method, confirmed, err := p.Observe(context.Background(), Reset)

	if confirmed {
		t.Fatalf("a closed proxy confirmed %q", method)
	}

	if !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}

func TestPartialDoesNotConfirmWhenNothingWasTruncated(t *testing.T) {
	const answer = "exactly-this"

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(len(answer)))
			_, _ = io.WriteString(w, answer)
		}),
	)
	defer server.Close()

	p, err := Open(loopback, strings.TrimPrefix(server.URL, "http://"), "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = p.Close() }()

	full, _ := p.measure(context.Background(), p.upstream, observeGrace)
	if full.total == 0 {
		t.Fatal("the control path measured nothing")
	}

	if err := p.Arm(Fault{Kind: Partial, Bytes: int(full.total)}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	_, confirmed, err := p.Observe(context.Background(), Partial)

	if confirmed {
		t.Fatalf(
			"a budget of %d bytes against a %d byte answer confirmed truncation; the "+
				"target received the dependency's complete answer",
			full.total,
			full.total,
		)
	}
	if !errors.Is(err, ErrAnswerTooShort) {
		t.Fatalf("err = %v, want ErrAnswerTooShort", err)
	}
}

func TestObserveHonoursCancellation(t *testing.T) {
	p := through(t)

	if err := p.Arm(Fault{Kind: Hang}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	started := time.Now()
	_, confirmed, _ := p.Observe(ctx, Hang)
	took := time.Since(started)

	if confirmed {
		t.Fatal("a cancelled confirmation still reported a verdict")
	}

	if took >= observeGrace {
		t.Fatalf(
			"a cancelled confirmation took %s; it ignored the context",
			took,
		)
	}
}

func TestObserveRefusesWhenADifferentFaultIsArmed(t *testing.T) {
	p := through(t)

	if err := p.Arm(Fault{Kind: Reset}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	_, confirmed, err := p.Observe(context.Background(), Hang)

	if confirmed {
		t.Fatal("the oracle confirmed a hang while a reset was armed")
	}

	if !errors.Is(err, ErrFaultNotObserved) {
		t.Fatalf("err = %v, want ErrFaultNotObserved", err)
	}
}

func TestConfirmationTrafficIsCountedSeparately(t *testing.T) {
	p := through(t)

	if err := p.Arm(Fault{Kind: Hang}); err != nil {
		t.Fatalf("arm: %v", err)
	}

	before := p.Counts()

	if _, _, err := p.Observe(context.Background(), Hang); err != nil {
		t.Fatalf("observe: %v", err)
	}

	if after := p.Counts(); after.Probes <= before.Probes {
		t.Fatal(
			"a confirmation dial was not recorded as khaos's own probe, so the run record " +
				"reports it as the target's traffic",
		)
	}
}

func TestMeasureReadsBothPathsOfTheDifferential(t *testing.T) {
	p := through(t)

	direct, _ := p.measure(context.Background(), p.upstream, observeGrace)
	if direct.total == 0 {
		t.Fatal(
			"the control path measured nothing, so no differential is possible",
		)
	}

	proxied, _ := p.measure(context.Background(), p.Addr(), observeGrace)

	if proxied.total != direct.total {
		t.Fatalf(
			"pass-through delivered %d bytes where the dependency answers %d",
			proxied.total,
			direct.total,
		)
	}
}

const (
	pingAlone = "*1\r\n$4\r\nPING\r\n"
	unheard   = "a request this dependency does not understand\r\n"
)

func listening(t *testing.T, serve func(net.Conn)) string {
	t.Helper()

	listener, err := net.Listen("tcp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				serve(conn)
			}()
		}
	}()

	return listener.Addr().String()
}

func respond(conn net.Conn) {
	reader := bufio.NewReader(conn)

	for {
		var parts int
		if _, err := fmt.Fscanf(reader, "*%d\r\n", &parts); err != nil {
			return
		}

		command := make([]string, parts)
		for i := range command {
			var length int
			if _, err := fmt.Fscanf(reader, "$%d\r\n", &length); err != nil {
				return
			}
			word := make([]byte, length+len("\r\n"))
			if _, err := io.ReadFull(reader, word); err != nil {
				return
			}
			command[i] = string(word[:length])
		}

		switch {
		case command[0] == "QUIT":
			_, _ = io.WriteString(conn, "+OK\r\n")
			return
		case parts == 1:
			_, _ = io.WriteString(conn, "+PONG\r\n")
		default:
			_, _ = fmt.Fprintf(
				conn, "$%d\r\n%s\r\n", len(command[1]), command[1],
			)
		}
	}
}

func inFrontOf(t *testing.T, upstream, probe string, fault Fault) *Proxy {
	t.Helper()

	p, err := Open(loopback, upstream, probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	if err := p.Arm(fault); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestEveryFaultIsConfirmedInTheProtocolOfTheDependency(t *testing.T) {
	upstream := listening(t, respond)

	for _, fault := range armable() {
		for _, inert := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/inert=%v", fault.Kind, inert), func(
				t *testing.T,
			) {
				t.Parallel()

				p := inFrontOf(t, upstream, ProbeRESP, fault)
				p.inert.Store(inert)

				seen, confirmed, err := p.Observe(t.Context(), fault.Kind)
				if err != nil {
					t.Fatal(err)
				}
				if confirmed == inert {
					t.Fatalf("confirmed = %v (%q)", confirmed, seen)
				}
			})
		}
	}
}

func TestADependencyThatDoesNotAnswerIsNotCalledUnreachable(t *testing.T) {
	for name, serve := range map[string]func(net.Conn){
		"it closes": respond,
		"it waits for more": func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := inFrontOf(
				t, listening(t, serve), unheard, Fault{Kind: Reset},
			)

			_, confirmed, err := p.Observe(t.Context(), Reset)

			if confirmed || !errors.Is(err, ErrDependencySilent) ||
				errors.Is(err, ErrDependencyUnreachable) {
				t.Fatalf("confirmed = %v, err = %v", confirmed, err)
			}
			for _, want := range []string{
				"--proxy-probe", strings.TrimSpace(unheard),
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestASlowCloseIsConfirmedOnlyWhereTheDependencyCloses(t *testing.T) {
	fault := Fault{Kind: SlowClose, Delay: testDelay}
	upstream := listening(t, respond)

	for _, inert := range []bool{false, true} {
		t.Run(fmt.Sprintf("inert=%v", inert), func(t *testing.T) {
			t.Parallel()

			p := inFrontOf(t, upstream, pingAlone, fault)
			p.inert.Store(inert)

			seen, confirmed, err := p.Observe(t.Context(), SlowClose)

			if confirmed || !errors.Is(err, ErrDependencyStaysOpen) {
				t.Fatalf("confirmed = %v (%q), err = %v", confirmed, seen, err)
			}
		})
	}
}
