/*
©AngelaMos | 2026
server_test.go

Tests for the listener, over real connections on 127.0.0.1

Where the address of the visitor matters, the connections are pipes that come out
of a listener without a network.

Tests:
  Every connection reaches the handler, also ten at the same time
  With 128 open connections a further one is closed, until one of them is done,
    and the log says where it came from
  One network gets half of the places at most, and the others go on
  Connections that are done do not count, however many there were
  The end of the context closes the listener
  An address that cannot work is an error, and so is a port that is taken

Connects to:
  server.go - the code under test
  handler_test.go - has closeQuietly()
*/

package mysql_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
)

type stubHandler struct {
	called       atomic.Int32
	lastCloseErr atomic.Value
	closed       chan struct{}
	once         sync.Once
}

func newStubHandler() *stubHandler {
	return &stubHandler{closed: make(chan struct{})}
}

func (s *stubHandler) HandleConnection(_ context.Context, conn net.Conn) {
	s.called.Add(1)
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.lastCloseErr.Store(err)
	}
	s.once.Do(func() { close(s.closed) })
}

func dialOnce(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	if cErr := conn.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) {
		return cErr
	}
	return nil
}

func runServer(
	t *testing.T,
	ctx context.Context,
	h mysql.ConnectionHandler,
) (addr string, done <-chan struct{}) {
	t.Helper()
	listener, err := mysql.Listen(ctx, "127.0.0.1:0")
	require.NoError(t, err)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		mysql.Serve(ctx, listener, h)
	}()
	return listener.Addr().String(), stopped
}

func TestServe_AcceptsConnectionAndDispatchesToHandler(t *testing.T) {
	h := newStubHandler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, done := runServer(t, ctx, h)

	require.NoError(t, dialOnce(addr))

	require.Eventually(t, func() bool {
		return h.called.Load() == 1
	}, 2*time.Second, 25*time.Millisecond,
		"single dial must dispatch to handler")

	cancel()
	<-done
}

func TestServe_HandlesMultipleConcurrentConnections(t *testing.T) {
	h := newStubHandler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, done := runServer(t, ctx, h)

	const n = 10
	results := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- dialOnce(addr)
		}()
	}
	wg.Wait()
	close(results)

	for err := range results {
		require.NoError(t, err)
	}

	require.Eventually(t, func() bool {
		return h.called.Load() == n
	}, 2*time.Second, 25*time.Millisecond,
		"all %d connections must be dispatched", n)

	cancel()
	<-done
}

type visitor struct {
	net.Conn
	address string
}

func (v visitor) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(
		netip.AddrPortFrom(netip.MustParseAddr(v.address), 40000),
	)
}

type entrance struct {
	t        *testing.T
	visitors chan net.Conn
	welcomed chan struct{}
	closed   chan struct{}
}

func openEntrance(t *testing.T) entrance {
	t.Helper()
	e := entrance{
		t:        t,
		visitors: make(chan net.Conn),
		welcomed: make(chan struct{}),
		closed:   make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mysql.Serve(ctx, e, e)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return e
}

func (e entrance) Accept() (net.Conn, error) {
	select {
	case conn := <-e.visitors:
		return conn, nil
	case <-e.closed:
		return nil, net.ErrClosed
	}
}

func (e entrance) Close() error {
	close(e.closed)
	return nil
}

func (e entrance) Addr() net.Addr { return &net.TCPAddr{} }

func (e entrance) HandleConnection(_ context.Context, conn net.Conn) {
	e.welcomed <- struct{}{}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		e.t.Errorf("the visitor has not left: %v", err)
	}
}

func (e entrance) visit(address string) (leave func(), isServed bool) {
	e.t.Helper()
	near, far := net.Pipe()
	leave = func() { closeQuietly(e.t, near) }
	e.t.Cleanup(leave)
	hungUpOn := make(chan error, 1)
	go func() {
		_, err := near.Read(make([]byte, 1))
		hungUpOn <- err
	}()
	e.visitors <- visitor{Conn: far, address: address}
	select {
	case <-e.welcomed:
		return leave, true
	case err := <-hungUpOn:
		if !errors.Is(err, io.EOF) {
			e.t.Errorf("neither served nor hung up on: %v", err)
		}
		return leave, false
	}
}

type sharedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *sharedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *sharedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func TestServe_LimitsOpenConnections(t *testing.T) {
	const limit = 128
	log, previous := &sharedLog{}, slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	e := openEntrance(t)
	var leave func()
	for i := range limit {
		var isServed bool
		leave, isServed = e.visit(fmt.Sprintf("203.0.113.%d", i))
		require.True(t, isServed, i)
	}

	_, isServed := e.visit("198.51.100.1")
	require.False(t, isServed)
	require.Contains(t, log.String(), "limit=128 source_ip=198.51.100.1\n")

	leave()
	require.Eventually(t, func() bool {
		_, isServed := e.visit("198.51.100.1")
		return isServed
	}, 2*time.Second, time.Millisecond, "who leaves makes room for another one")
}

func TestServe_LeavesHalfOfItsPlacesToOtherNetworks(t *testing.T) {
	const half = 64
	for name, tc := range map[string]struct{ takesAll, another string }{
		"address":      {"203.0.113.9", "203.0.113.10"},
		"IPv6 network": {"2001:db8:0:1::%x", "2001:db8:0:2::1"},
	} {
		t.Run(name, func(t *testing.T) {
			e := openEntrance(t)
			next := 0
			visitAgain := func() (leave func(), isServed bool) {
				next++
				address := tc.takesAll
				if strings.Contains(address, "%") {
					address = fmt.Sprintf(address, next)
				}
				return e.visit(address)
			}
			var leave func()
			for i := range half {
				var isServed bool
				leave, isServed = visitAgain()
				require.True(t, isServed, i)
			}

			_, isServed := visitAgain()
			require.False(t, isServed)
			leaveAsWell, isServed := e.visit(tc.another)
			require.True(t, isServed)

			leave()
			leaveAsWell()
			require.Eventually(t, func() bool {
				_, isServed := visitAgain()
				return isServed
			}, 2*time.Second, time.Millisecond)
		})
	}
}

func TestServe_CountsOnlyWhoIsThere(t *testing.T) {
	const visits = 1000
	e := openEntrance(t)
	for i := range visits {
		require.Eventually(t, func() bool {
			leave, isServed := e.visit("203.0.113.9")
			leave()
			return isServed
		}, 2*time.Second, time.Millisecond, i)
	}
}

func TestServe_ContextCancellationStopsListenerCleanly(t *testing.T) {
	h := newStubHandler()
	ctx, cancel := context.WithCancel(context.Background())

	addr, done := runServer(t, ctx, h)
	require.NoError(t, dialOnce(addr))
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return within 2s after context cancellation")
	}

	require.Error(t, dialOnce(addr),
		"listener must be closed after context cancellation")
}

func TestListen_SaysWhyItCannot(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { closeQuietly(t, taken) })
	for _, addr := range []string{
		taken.Addr().String(), "not-a-valid-addr:not-a-port",
	} {
		t.Run(addr, func(t *testing.T) {
			listener, lErr := mysql.Listen(context.Background(), addr)

			require.ErrorContains(t, lErr, "mysql: listen on "+addr)
			require.Nil(t, listener)
		})
	}
}
