/*
©AngelaMos | 2026
race_test.go

Tests for arming and disarming while a connection is just being accepted

A hang that works costs an attempt the whole 150 ms, so 100 proxies share the
2000 attempts of the first test and wait side by side.

Tests:
  A hang that is armed in that moment never arrives as a reset
  No connection is held any longer once Disarm has run

Connects to:
  proxy.go - has swap(), track() and handle(), the code under test
  observe.go (proxy) - has isTimeout()
  proxy_test.go - has through(), upstreamServer() and probeWait
*/

package proxy

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	raceAttempts = 2000

	raceProxies = 100
	raceWindow  = 150 * time.Millisecond
)

func TestAnArmedHangNeverArrivesAsAReset(t *testing.T) {
	upstream := strings.TrimPrefix(upstreamServer(t).URL, "http://")

	var (
		resets  atomic.Int64
		clients sync.WaitGroup
	)
	for range raceProxies {
		p, err := Open(loopback, upstream, "")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })

		clients.Go(func() {
			for range raceAttempts / raceProxies {
				reset, err := resetByAHang(p)
				if err != nil {
					t.Error(err)
					return
				}
				if reset {
					resets.Add(1)
				}
			}
		})
	}
	clients.Wait()

	if arrived := resets.Load(); arrived > 0 {
		t.Fatalf(
			"%d of %d armed hangs arrived as a reset. A handler read the new fault with a "+
				"stale generation, so the connection was refused and closed rather than held, and "+
				"the operator measured the other fault in the catalogue",
			arrived,
			raceAttempts,
		)
	}
}

func resetByAHang(p *Proxy) (bool, error) {
	p.Disarm()

	conn, err := net.DialTimeout(network, p.Addr(), probeWait)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if err := p.Arm(Fault{Kind: Hang}); err != nil {
		return false, err
	}

	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(raceWindow))
	_, err = conn.Read(make([]byte, 64))

	return errors.Is(err, syscall.ECONNRESET), nil
}

func TestNoConnectionOutlivesTheRevertThatShouldHaveFreedIt(t *testing.T) {
	p := through(t)

	for attempt := range raceAttempts {
		if err := p.Arm(Fault{Kind: Hang}); err != nil {
			t.Fatalf("arm: %v", err)
		}

		conn, err := net.DialTimeout(network, p.Addr(), probeWait)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}

		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		p.Disarm()

		_ = conn.SetReadDeadline(time.Now().Add(probeWait))
		_, readErr := conn.Read(make([]byte, 64))
		_ = conn.Close()

		if isTimeout(readErr) {
			t.Fatalf(
				"attempt %d: a connection was still held %s after the revert. The ceiling "+
					"is %s against a five second recovery window, so the target reads as one that "+
					"never came back and khaos manufactures that verdict itself",
				attempt,
				probeWait,
				hangCeiling,
			)
		}
	}
}
