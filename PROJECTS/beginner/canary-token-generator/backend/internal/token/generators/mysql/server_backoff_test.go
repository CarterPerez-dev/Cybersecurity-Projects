/*
©AngelaMos | 2026
server_backoff_test.go

Tests for the accept loop, with the fake clock of testing/synctest

They belong to the package itself, because serve is not exported. flakyListener
takes the results of Accept from a list.

Tests:
  After each failure the loop waits twice as long, up to a second
  A connection in between brings the wait back to 5 ms
  The loop returns once the open logins are done
  The end of the context interrupts a wait

Connects to:
  server.go - the code under test
*/

package mysql

import (
	"context"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type flakyListener struct {
	net.Listener
	outcomes []error
	calls    []time.Time
	exhaust  context.CancelFunc
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.calls = append(l.calls, time.Now())
	attempt := len(l.calls) - 1
	if attempt >= len(l.outcomes) {
		l.exhaust()
		return nil, net.ErrClosed
	}
	if err := l.outcomes[attempt]; err != nil {
		return nil, err
	}
	server, client := net.Pipe()
	return server, client.Close()
}

type hangUp struct{}

func (hangUp) HandleConnection(_ context.Context, conn net.Conn) {
	if err := conn.Close(); err != nil {
		return
	}
}

func TestServe_WaitsLongerAfterEachAcceptError(t *testing.T) {
	const accepted = 9
	outcomes := make([]error, 12)
	for i := range outcomes {
		outcomes[i] = syscall.EMFILE
	}
	outcomes[accepted] = nil

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		listener := &flakyListener{outcomes: outcomes, exhaust: cancel}

		serve(ctx, listener, hangUp{})

		waits := make([]time.Duration, 0, len(outcomes))
		for i := range outcomes {
			waits = append(waits, listener.calls[i+1].Sub(listener.calls[i]))
		}
		require.Equal(t, []time.Duration{
			5 * time.Millisecond,
			10 * time.Millisecond,
			20 * time.Millisecond,
			40 * time.Millisecond,
			80 * time.Millisecond,
			160 * time.Millisecond,
			320 * time.Millisecond,
			640 * time.Millisecond,
			time.Second,
			0,
			5 * time.Millisecond,
			10 * time.Millisecond,
		}, waits)
	})
}

type slowLogin struct{ takes time.Duration }

func (s slowLogin) HandleConnection(ctx context.Context, conn net.Conn) {
	time.Sleep(s.takes)
	hangUp{}.HandleConnection(ctx, conn)
}

func TestServe_ReturnsOnceTheOpenLoginsAreDone(t *testing.T) {
	const loginTakes = 3 * time.Second
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		listener := &flakyListener{outcomes: []error{nil}, exhaust: cancel}
		start := time.Now()

		serve(ctx, listener, slowLogin{loginTakes})

		require.Equal(t, loginTakes, time.Since(start))
	})
}

func TestServe_StopsWhileItWaitsToAcceptAgain(t *testing.T) {
	const stopAfter = 1500 * time.Millisecond
	outcomes := make([]error, 100)
	for i := range outcomes {
		outcomes[i] = syscall.EMFILE
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		listener := &flakyListener{outcomes: outcomes, exhaust: cancel}
		time.AfterFunc(stopAfter, cancel)
		start := time.Now()

		serve(ctx, listener, hangUp{})

		require.Equal(t, stopAfter, time.Since(start))
	})
}
