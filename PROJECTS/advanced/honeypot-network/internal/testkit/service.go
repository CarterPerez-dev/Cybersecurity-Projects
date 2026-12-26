/*
©AngelaMos | 2026
service.go

Runs a honeypot service on a free local port for tests

A service binds its port some time after FreePort has returned it. The
ports therefore stay below 30000. From there on Kubernetes may redirect
them, which no listener shows, and from 32768 on Linux hands them out
for outgoing connections. Packages are tested at the same time, so
FreePort also holds the UDP port of the same number until the test
ends, which keeps the other test processes away from it.

Timeout is how long a test waits for what should happen. Limit is for
the timeout of a service that has to run out during the test: short
enough to wait for, but long enough for a login on a busy machine.
*/

package testkit

import (
	"context"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	Timeout = 30 * time.Second
	Limit   = time.Second
	Tick    = 20 * time.Millisecond

	firstPort = 20000
	portCount = 10000
)

var nextPort atomic.Uint32

func init() {
	nextPort.Store(uint32(time.Now().UnixNano()))
}

type Harness struct {
	Config  *config.Config
	Bus     *event.Bus
	Events  *event.Publisher
	Logger  *zerolog.Logger
	Tracker *session.Tracker
	Limiter *ratelimit.IPLimiter
	Stop    func()
}

func NewHarness(t *testing.T) *Harness {
	t.Helper()

	logger := zerolog.Nop()
	bus := event.NewBus()
	unlimited := ratelimit.NewIPLimiter(rate.Inf, 1)
	t.Cleanup(unlimited.Stop)
	h := &Harness{
		Config:  config.Default(),
		Bus:     bus,
		Events:  event.NewPublisher(bus, unlimited),
		Logger:  &logger,
		Tracker: session.NewTracker(),
		Limiter: unlimited,
	}
	h.Config.Log.ReplayDir = t.TempDir()
	return h
}

func (h *Harness) LimitEvents(
	t *testing.T, every time.Duration, burst int,
) {
	t.Helper()

	budget := ratelimit.NewIPLimiter(rate.Every(every), burst)
	t.Cleanup(budget.Stop)
	h.Events = event.NewPublisher(h.Bus, budget)
}

func (h *Harness) Run(
	t *testing.T, svc types.Service, port int,
) string {
	t.Helper()

	h.Stop = Start(t, svc)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	h.SendAndHangUp(t, addr, "")
	return addr
}

func Start(t *testing.T, svc types.Service) (stop func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = svc.Start(ctx)
	}()
	stop = func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(Timeout):
			t.Error("the service did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func FreePort(t *testing.T) int {
	t.Helper()

	for range portCount {
		port := firstPort + int(nextPort.Add(1)%portCount)
		if reserve(t, fmt.Sprintf(":%d", port)) {
			return port
		}
	}

	t.Fatal("no free port")
	return 0
}

func reserve(t *testing.T, addr string) bool {
	t.Helper()

	reservation, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	t.Cleanup(func() { _ = reservation.Close() })

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	require.NoError(t, listener.Close())
	return true
}

func Dial(t *testing.T, addr string) net.Conn {
	t.Helper()

	var conn net.Conn
	require.Eventually(t, func() bool {
		var err error
		conn, err = net.DialTimeout("tcp", addr, Timeout)
		return err == nil
	}, Timeout, Tick, "nothing listens on %s", addr)

	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(Timeout)))
	return conn
}

func (h *Harness) SendAndHangUp(
	t *testing.T, addr, input string,
) *types.Session {
	t.Helper()

	ended := make(chan *types.Session, 1)
	h.Tracker.SetOnEnd(func(sess *types.Session) { ended <- sess })
	defer h.Tracker.SetOnEnd(nil)
	conn := Dial(t, addr)
	_, err := io.WriteString(conn, input)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	select {
	case sess := <-ended:
		return sess
	case <-time.After(Timeout):
		t.Fatal("the session goes on without its client")
		return nil
	}
}

func Next(
	t *testing.T, events <-chan *types.Event,
) *types.Event {
	t.Helper()

	select {
	case ev := <-events:
		return ev
	case <-time.After(Timeout):
		t.Fatal("no event arrived")
		return nil
	}
}

func RequireClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	_, err := io.Copy(io.Discard, conn)
	require.NoError(t, err, "the service kept the connection open")
}

func HeapInUse() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapInuse
}

func Stacks() string {
	all := make([]byte, 8<<20)
	return string(all[:runtime.Stack(all, true)])
}
