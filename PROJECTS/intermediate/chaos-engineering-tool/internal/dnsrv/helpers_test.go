/*
©AngelaMos | 2026
helpers_test.go

Helpers that start the resolver, and a server for the names it does not have

startResolver() listens on free loopback ports, so no test needs port 53 or
Docker. testUpstreamServer() knows one name and answers NXDOMAIN for all others.
trapFor() makes a fault of any kind that can be armed. deliverableKinds() lists
these kinds, so the tests that go through it also cover a new one.

Connects to:
  observe_test.go, resolver_test.go, control_test.go - arm faults on it
  rotate_test.go, lifetime_test.go, concurrent_rotation_test.go - use it as well
  resolver.go, client.go - what is started
*/

package dnsrv

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

const (
	testHost     = "dependency.khaos.test."
	testControl  = "control.khaos.test."
	testAddress  = "10.77.77.7"
	testNonce    = "test-nonce-0123456789abcdef"
	testUpstream = "upstream.elsewhere.test."
	testUpAddr   = "10.88.88.8"
	loopbackAny  = "127.0.0.1:0"

	testRotatedAddress = "10.99.99.9"
)

func testUpstreamServer(t *testing.T) string {
	t.Helper()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(req)

		if len(req.Question) > 0 &&
			dns.CanonicalName(req.Question[0].Name) == testUpstream &&
			req.Question[0].Qtype == dns.TypeA {
			rr, err := dns.NewRR(
				fmt.Sprintf("%s 42 IN A %s", testUpstream, testUpAddr),
			)
			if err == nil {
				reply.Answer = append(reply.Answer, rr)
			}
		} else {
			reply.SetRcode(req, dns.RcodeNameError)
		}

		_ = w.WriteMsg(reply)
	})

	conn, listener, err := bindBoth(loopbackAny)
	if err != nil {
		t.Fatalf("bind test upstream: %v", err)
	}

	udp := &dns.Server{PacketConn: conn, Handler: mux}
	tcp := &dns.Server{Listener: listener, Handler: mux}

	started := make(chan struct{}, 2)
	udp.NotifyStartedFunc = func() { started <- struct{}{} }
	tcp.NotifyStartedFunc = func() { started <- struct{}{} }

	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()

	<-started
	<-started

	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})

	return conn.LocalAddr().String()
}

func startResolver(t *testing.T) (*Resolver, *Client) {
	t.Helper()

	upstream := testUpstreamServer(t)

	resolver, err := New(Config{
		Listen:   loopbackAny,
		Upstream: upstream,
		Nonce:    testNonce,
		Control:  testControl,
		Zone: map[string]string{
			testHost:    testAddress,
			testControl: testAddress,
		},
	})
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	if err := resolver.Serve(); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if err := resolver.ServeControl(loopbackAny); err != nil {
		t.Fatalf("serve control: %v", err)
	}

	t.Cleanup(func() { _ = resolver.Shutdown() })

	client := NewClient(
		resolver.Addr(),
		"http://"+resolver.ControlAddr(),
		testNonce,
		testControl,
	)

	client.Zone = resolver.Zone()

	return resolver, client
}

func ask(t *testing.T, client *Client, name, proto string) answer {
	t.Helper()
	return client.ask(name, proto)
}

func mustArm(t *testing.T, client *Client, trap Trap) {
	t.Helper()

	if _, err := client.Arm(t.Context(), trap); err != nil {
		t.Fatalf("arm %s: %v", trap.Kind, err)
	}
}

func deliverableKinds() []Kind {
	out := make([]Kind, 0, len(Kinds()))
	for _, name := range Kinds() {
		kind := Kind(name)
		if Deliverable(kind) {
			out = append(out, kind)
		}
	}
	return out
}

func trapFor(kind Kind) Trap {
	trap := Trap{Kind: kind, Host: testHost}

	if kind == AddressRotated {
		trap.Address = testRotatedAddress
	}

	if kind == SlowResponse {
		trap.Delay = slowMargin * 2
	}

	return trap
}
