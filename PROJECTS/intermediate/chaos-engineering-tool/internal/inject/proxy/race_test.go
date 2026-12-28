// ©AngelaMos | 2026
// race_test.go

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

	// A hang that holds costs its attempt the whole window, so the attempts are
	// spread over proxies that wait side by side.
	raceProxies = 100
	raceWindow  = 150 * time.Millisecond
)

// An armed fault must arrive as ITSELF. A handler that reads the new fault with
// the old generation is refused by track, and then it closes the client instead
// of holding it: an armed hang comes out as a reset, and the two hit different
// branches in almost every client.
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

// resetByAHang arms a hang while the proxy is still accepting a connection. One
// that was already being forwarded is dropped cleanly, which is no reset.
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

// The mirror of the above, for the property the generation counter exists to
// provide: a connection accepted just before a revert must not be left held by
// nothing once the revert has run.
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
