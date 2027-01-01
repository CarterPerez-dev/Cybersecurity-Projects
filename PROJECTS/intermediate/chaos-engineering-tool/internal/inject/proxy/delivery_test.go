/*
©AngelaMos | 2026
delivery_test.go

Tests for counting what the target itself does at the proxy

The target has the address 127.0.0.2 here. The probe of khaos comes from
127.0.0.1, so the two can be told apart.

Tests:
  Only the target counts, and only one of the counters starts again at Disarm
  A target that keeps its connection counts each time it uses it

Connects to:
  delivery.go - the code under test
  proxy_test.go - has through() and probeWait
*/

package proxy

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestDeliveryCountsOnlyTheWatchedTarget(t *testing.T) {
	p := through(t)
	if err := p.WatchSources([]string{"127.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if err := p.Arm(Fault{Kind: EOF}); err != nil {
		t.Fatal(err)
	}
	_, confirmed, err := p.Observe(t.Context(), EOF)
	if err != nil || !confirmed {
		t.Fatalf("confirmation: %v, %v", confirmed, err)
	}
	if count, _ := p.FaultConnections(); count != 0 {
		t.Fatal("confirmation was attributed to the target")
	}
	dialer := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
		Timeout:   time.Second,
	}
	conn, err := dialer.DialContext(t.Context(), "tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(conn)
	_ = conn.Close()
	if count, _ := p.FaultConnections(); count != 1 {
		t.Fatalf("target count = %d, want 1", count)
	}
	p.Disarm()
	if count, _ := p.FaultConnections(); count != 0 {
		t.Fatal("fault delivery survived disarm")
	}
	if count, _ := p.TargetUses(); count != 1 {
		t.Fatal("baseline counter was reset with the fault")
	}
}

func TestATargetThatKeepsItsConnectionIsCountedWheneverItUsesIt(
	t *testing.T,
) {
	const target = "127.0.0.2"

	p := through(t)
	if err := p.WatchSources([]string{target}); err != nil {
		t.Fatal(err)
	}

	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(target)}}
	client := &http.Client{
		Timeout:   probeWait,
		Transport: &http.Transport{DialContext: dialer.DialContext},
	}
	t.Cleanup(client.CloseIdleConnections)

	uses := int64(0)
	for request := range 3 {
		response, err := client.Get("http://" + p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()

		before := uses
		if uses, _ = p.TargetUses(); uses <= before {
			t.Errorf(
				"%d uses before request %d and %d after it",
				before, request, uses,
			)
		}
	}

	if accepted := p.Counts().Accepted; accepted != 1 {
		t.Fatalf("%d connections, so this is not the case under test", accepted)
	}
}
