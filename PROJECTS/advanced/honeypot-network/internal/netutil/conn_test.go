/*
©AngelaMos | 2026
conn_test.go

Tests for the limits on how long a client may stall

They use net.Pipe and the clock of synctest, so minutes pass at once.

Tests:
  The login limit counts from the start, whatever the client sends
  LoginDone lifts it, also for a read that is already waiting
  The idle limit starts over with every read and every write
  Zero switches a limit off

Connects to:
  conn.go - the code under test
*/

package netutil

import (
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var limits = Timeouts{Login: time.Minute, Idle: 5 * time.Minute}

func connected(
	t *testing.T, limits Timeouts,
) (conn *Conn, client net.Conn) {
	t.Helper()

	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	return NewConn(server, limits), client
}

func sendEvery(client io.Writer, pause time.Duration, times int) {
	for range times {
		time.Sleep(pause)
		_, _ = client.Write([]byte("x"))
	}
}

func readUntilTimeout(t *testing.T, conn io.Reader) time.Duration {
	t.Helper()

	start := time.Now()
	_, err := io.Copy(io.Discard, conn)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	return time.Since(start)
}

func TestSilentClientRunsIntoTheLoginLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _ := connected(t, limits)
		assert.Equal(t, limits.Login, readUntilTimeout(t, conn))
	})
}

func TestLoginLimitCannotBeStretched(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, client := connected(t, limits)
		go sendEvery(client, limits.Login/10, 9)
		assert.Equal(t, limits.Login, readUntilTimeout(t, conn))
	})
}

func TestLoginLiftsTheLimitOfAWaitingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _ := connected(t, limits)
		time.AfterFunc(limits.Login/2, conn.LoginDone)
		assert.Equal(t,
			limits.Login/2+limits.Idle, readUntilTimeout(t, conn),
		)
	})
}

func TestIdleLimitStartsOverWithEveryRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, client := connected(t, limits)
		conn.LoginDone()
		go sendEvery(client, limits.Idle/2, 6)
		assert.Equal(t, 4*limits.Idle, readUntilTimeout(t, conn))
	})
}

func TestEveryWriteGetsTheIdleLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _ := connected(t, limits)
		conn.LoginDone()
		time.Sleep(2 * limits.Idle)

		start := time.Now()
		_, err := conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		assert.Equal(t, limits.Idle, time.Since(start))
	})
}

func TestZeroSwitchesALimitOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		beforeLogin, first := connected(t, Timeouts{})
		afterLogin, second := connected(
			t, Timeouts{Login: limits.Login},
		)
		afterLogin.LoginDone()

		go sendEvery(io.MultiWriter(first, second), 24*time.Hour, 1)
		for _, conn := range []*Conn{beforeLogin, afterLogin} {
			_, err := io.ReadFull(conn, make([]byte, 1))
			require.NoError(t, err)
		}
	})
}
