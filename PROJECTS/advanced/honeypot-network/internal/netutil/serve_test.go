/*
©AngelaMos | 2026
serve_test.go

Tests for the accept loop that the raw TCP honeypots share

Tests:
  A silent connection is closed
  A panic ends only its own connection and is logged
  The end of the context closes everything, and Serve waits for the handlers
  A failed write ends the context of a handler, which can still read the rest
  One address holds ten connections at most, until it closes one of them
  A failing Accept is retried after a growing delay, a closed listener is not

Connects to:
  serve.go, conn.go - the code under test
  constants.go - DefaultMaxConnections is the limit for one address
*/

package netutil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	timeout = 30 * time.Second
	tick    = 10 * time.Millisecond
)

func echo(_ context.Context, conn *Conn) {
	_, _ = io.Copy(conn, conn)
}

func startServer(
	t *testing.T, limits Timeouts, handle Handler,
) (string, context.CancelFunc, <-chan error) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stopped := make(chan error, 1)
	go func() {
		stopped <- Serve(ctx, listener, limits, zerolog.Nop(), handle)
	}()
	return listener.Addr().String(), cancel, stopped
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, timeout)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(timeout)))
	return conn
}

func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()

	_, err := io.WriteString(conn, "x")
	require.NoError(t, err)
	_, err = io.ReadFull(conn, make([]byte, 1))
	require.NoError(t, err)
}

func requireClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	_, err := io.Copy(io.Discard, conn)
	require.NoError(t, err, "the server kept the connection open")
}

func requireStopped(t *testing.T, stopped <-chan error) {
	t.Helper()

	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(timeout):
		t.Fatal("serve did not return")
	}
}

func TestSilentConnectionIsClosed(t *testing.T) {
	addr, _, _ := startServer(t, Timeouts{Login: 10 * tick}, echo)
	requireClosed(t, dial(t, addr))
}

func TestPanicEndsOnlyItsOwnConnection(t *testing.T) {
	var connections atomic.Int32
	addr, _, _ := startServer(t, Timeouts{},
		func(ctx context.Context, conn *Conn) {
			if connections.Add(1) == 2 {
				panic("hostile input")
			}
			echo(ctx, conn)
		},
	)

	first := dial(t, addr)
	requireEcho(t, first)
	requireClosed(t, dial(t, addr))

	requireEcho(t, first)
	requireEcho(t, dial(t, addr))
}

func TestPanicMessageIsLogged(t *testing.T) {
	var log bytes.Buffer
	func() {
		defer Recover(zerolog.New(&log))
		first := func(args []string) string { return args[0] }
		first(nil)
	}()
	assert.Contains(t, log.String(), "index out of range")
}

func TestCancelStopsTheLoopAndClosesConnections(t *testing.T) {
	addr, cancel, stopped := startServer(t, Timeouts{}, echo)
	conn := dial(t, addr)
	requireEcho(t, conn)

	cancel()

	requireStopped(t, stopped)
	requireClosed(t, conn)
}

func TestServeReturnsAfterItsHandlers(t *testing.T) {
	var finished atomic.Bool
	addr, cancel, stopped := startServer(t, Timeouts{},
		func(ctx context.Context, conn *Conn) {
			echo(ctx, conn)
			time.Sleep(10 * tick)
			finished.Store(true)
		},
	)
	requireEcho(t, dial(t, addr))

	cancel()

	requireStopped(t, stopped)
	assert.True(t, finished.Load())
}

func TestFailedWriteEndsTheContextButNotTheConnection(t *testing.T) {
	received := make(chan string, 1)
	addr, _, _ := startServer(t, Timeouts{},
		func(ctx context.Context, conn *Conn) {
			for ctx.Err() == nil {
				_, _ = conn.Write([]byte("x"))
			}
			input, _ := io.ReadAll(conn)
			received <- string(input)
		},
	)

	conn := dial(t, addr)
	_, err := io.WriteString(conn, "last words")
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	select {
	case input := <-received:
		assert.Equal(t, "last words", input)
	case <-time.After(timeout):
		t.Fatal("the context goes on without the client")
	}
}

func TestOneAddressCannotHoardConnections(t *testing.T) {
	addr, _, _ := startServer(t, Timeouts{}, echo)

	var open []net.Conn
	for range config.DefaultMaxConnections {
		conn := dial(t, addr)
		requireEcho(t, conn)
		open = append(open, conn)
	}
	requireClosed(t, dial(t, addr))

	require.NoError(t, open[0].Close())
	require.Eventually(t, func() bool {
		conn := dial(t, addr)
		_, err := io.WriteString(conn, "x")
		if err != nil {
			return false
		}
		_, err = conn.Read(make([]byte, 1))
		return err == nil
	}, timeout, tick, "a closed connection makes room for another")
	requireEcho(t, open[1])
}

type brokenListener struct {
	net.Listener
	accepts []time.Time
}

func (l *brokenListener) Accept() (net.Conn, error) {
	l.accepts = append(l.accepts, time.Now())
	return nil, errors.New("too many open files")
}

func (l *brokenListener) Close() error { return nil }

func TestFailingAcceptIsRetriedWithAGrowingDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := &brokenListener{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		require.NoError(t, Serve(
			ctx, listener, Timeouts{}, zerolog.Nop(), echo,
		))

		pause := func(i int) time.Duration {
			return listener.accepts[i+1].Sub(listener.accepts[i])
		}
		assert.Equal(t, minAcceptDelay, pause(0))
		assert.Equal(t, 2*minAcceptDelay, pause(1))
		assert.Equal(t,
			maxAcceptDelay, pause(len(listener.accepts)-2),
		)
	})
}

func TestClosedListenerEndsTheLoop(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, listener.Close())

	err = Serve(
		context.Background(), listener, Timeouts{}, zerolog.Nop(), echo,
	)
	require.ErrorIs(t, err, net.ErrClosed)
}
