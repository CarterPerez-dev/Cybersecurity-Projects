/*
©AngelaMos | 2026
server_test.go

Tests for the life of the HTTP server, from the start to the shutdown

The tests of the shutdown belong to the package itself, so that they can put a
listener without a network under the server. Its connections are pipes, which
work with the fake clock of testing/synctest.

Tests:
  Start serves the routes, and returns once the server is shut down
  Start says when the address is taken
  During the drain delay new requests are served, and /readyz says 503
  A request that is under way gets until the end of ShutdownTimeout
  A shutdown can be cut short by its context

Connects to:
  server.go - the code under test
  handler.go (health) - answers /readyz
*/

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/health"
)

const (
	drainDelay      = 5 * time.Second
	shutdownTimeout = 15 * time.Second
)

type answering struct{}

func (answering) Ping(context.Context) error { return nil }

func newServer(address *net.TCPAddr) *Server {
	logger := slog.New(slog.DiscardHandler)
	s := New(Config{
		ServerConfig: config.ServerConfig{
			Host:            address.IP.String(),
			Port:            address.Port,
			ReadTimeout:     time.Minute,
			WriteTimeout:    time.Minute,
			ShutdownTimeout: shutdownTimeout,
		},
		HealthHandler: health.NewHandler(logger, answering{}, answering{}),
		Logger:        logger,
	})
	s.healthHandler.RegisterRoutes(s.Router())
	return s
}

func anyPort() *net.TCPAddr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func TestStart_ServesUntilTheShutdown(t *testing.T) {
	t.Parallel()
	s := newServer(anyPort())
	address := make(chan string, 1)
	s.httpServer.BaseContext = func(l net.Listener) context.Context {
		address <- l.Addr().String()
		return context.Background()
	}
	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()

	resp, err := http.Get("http://" + <-address + "//readyz/")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	require.NoError(t, s.Shutdown(context.Background(), 0))
	require.NoError(t, <-stopped)
}

func TestStart_SaysWhenTheAddressIsTaken(t *testing.T) {
	t.Parallel()
	taken, err := net.ListenTCP("tcp", anyPort())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, taken.Close()) })
	address, ok := taken.Addr().(*net.TCPAddr)
	require.True(t, ok)

	require.ErrorContains(
		t, newServer(address).Start(), "address already in use",
	)
}

type pipes struct {
	connections chan net.Conn
	closed      chan struct{}
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case conn := <-p.connections:
		return conn, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipes) Close() error {
	close(p.closed)
	return nil
}

func (p *pipes) Addr() net.Addr { return anyPort() }

func (p *pipes) dial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case p.connections <- server:
		return client, nil
	case <-p.closed:
		return nil, errors.New("connection refused")
	}
}

type visitors struct {
	client *http.Client
	start  time.Time
}

type answer struct {
	status int
	after  time.Duration
}

func (v *visitors) get(path string) answer {
	resp, err := v.client.Get("http://canary" + path)
	if err != nil {
		return answer{after: time.Since(v.start)}
	}
	_, err = io.Copy(io.Discard, resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return answer{after: time.Since(v.start)}
	}
	return answer{resp.StatusCode, time.Since(v.start)}
}

func serveOnPipes(t *testing.T) (*Server, *visitors) {
	t.Helper()
	s := newServer(anyPort())
	s.Router().Get("/takes/{time}", func(
		w http.ResponseWriter, r *http.Request,
	) {
		takes, err := time.ParseDuration(r.PathValue("time"))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		time.Sleep(takes)
	})
	network := &pipes{
		connections: make(chan net.Conn), closed: make(chan struct{}),
	}
	go func() {
		if err := s.httpServer.Serve(network); !errors.Is(
			err, http.ErrServerClosed,
		) {
			t.Errorf("serve: %v", err)
		}
	}()
	return s, &visitors{
		client: &http.Client{Transport: &http.Transport{
			DialContext: network.dial, DisableKeepAlives: true,
		}},
		start: time.Now(),
	}
}

func TestShutdown_ServesWhileLoadBalancersTakeNotice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, visitors := serveOnPipes(t)
		require.Equal(t, http.StatusOK, visitors.get("/readyz").status)
		stopped := make(chan error, 1)
		go func() { stopped <- s.Shutdown(t.Context(), drainDelay) }()

		time.Sleep(drainDelay - time.Second)
		require.Equal(
			t, http.StatusServiceUnavailable, visitors.get("/readyz").status,
		)
		require.Equal(t, http.StatusOK, visitors.get("/takes/0s").status)

		time.Sleep(2 * time.Second)
		require.Zero(t, visitors.get("/takes/0s").status)
		require.NoError(t, <-stopped)
	})
}

func TestShutdown_WaitsForRequestsThatAreUnderWay(t *testing.T) {
	const (
		longestPoll = 500*time.Millisecond + 500*time.Millisecond/10
		all         = drainDelay + shutdownTimeout
	)
	for name, tc := range map[string]struct {
		takes     time.Duration
		stopAfter time.Duration
		stopErr   error
	}{
		"one that ends in time": {19 * time.Second, 19 * time.Second, nil},
		"one that does not":     {30 * time.Second, all, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, visitors := serveOnPipes(t)
				served := make(chan answer, 1)
				go func() {
					served <- visitors.get("/takes/" + tc.takes.String())
				}()
				synctest.Wait()

				err := s.Shutdown(t.Context(), drainDelay)

				require.ErrorIs(t, err, tc.stopErr)
				require.InDelta(
					t, tc.stopAfter, time.Since(visitors.start),
					float64(longestPoll),
				)
				require.Equal(t, answer{http.StatusOK, tc.takes}, <-served)
			})
		})
	}
}

func TestShutdown_EndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, visitors := serveOnPipes(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		require.ErrorIs(
			t, s.Shutdown(ctx, drainDelay), context.DeadlineExceeded,
		)

		require.Equal(t, time.Second, time.Since(visitors.start))
		require.NoError(t, s.httpServer.Close())
	})
}
