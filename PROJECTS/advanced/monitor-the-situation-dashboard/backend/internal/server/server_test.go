/*
©AngelaMos | 2026
server_test.go

Tests for the HTTP server, with connections to a port of this machine

Tests:
  A client that takes too long for its request, its answer or its next request
    loses the connection
  A request that is running when the server stops still gets its answer
  The health checks say that the server stops, and only then it does
  A path is the same with a slash too many

Connects to:
  server.go - the code under test
  main_test.go (cmd/api) - tests the routes behind it
*/

package server_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/health"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/server"
)

const (
	loopback  = "127.0.0.1"
	patience  = 20 * time.Second
	aRequest  = "GET / HTTP/1.1\r\nHost: test\r\n\r\n"
	theAnswer = "the answer"
)

func start(
	t *testing.T,
	cfg config.ServerConfig,
	route http.HandlerFunc,
) (srv *server.Server, address string) {
	t.Helper()
	free, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
	require.NoError(t, err)
	address = free.Addr().String()
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	require.NoError(t, free.Close())

	cfg.Host, cfg.ShutdownTimeout = loopback, patience
	cfg.Port, err = strconv.Atoi(port)
	require.NoError(t, err)
	srv = server.New(server.Config{
		ServerConfig: cfg, Logger: slog.New(slog.DiscardHandler),
	})
	srv.Router().Get("/", route)
	var running sync.WaitGroup
	running.Go(func() { _ = srv.Start() })
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background(), 0)
		running.Wait()
	})
	return srv, address
}

func send(t *testing.T, address, request string) (answer func() string) {
	t.Helper()
	var conn net.Conn
	require.Eventually(t, func() bool {
		var err error
		conn, err = net.Dial("tcp", address)
		return err == nil
	}, patience, 10*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(patience)))
	_, err := io.WriteString(conn, request)
	require.NoError(t, err)
	return func() string {
		received, err := io.ReadAll(conn)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded,
			"the server keeps the connection open")
		return string(received)
	}
}

func TestServer_NoClientKeepsAConnectionForEver(t *testing.T) {
	const limit = 100 * time.Millisecond
	for name, tc := range map[string]struct {
		cfg      config.ServerConfig
		request  string
		takes    time.Duration
		answered bool
	}{
		"a request that does not end": {
			cfg:     config.ServerConfig{ReadTimeout: limit},
			request: "GET / HTTP/1.1\r\n",
		},
		"an answer that takes too long": {
			cfg:     config.ServerConfig{WriteTimeout: limit},
			request: aRequest, takes: 3 * limit,
		},
		"no second request": {
			cfg:     config.ServerConfig{IdleTimeout: limit},
			request: aRequest, answered: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, address := start(t, tc.cfg,
				func(w http.ResponseWriter, _ *http.Request) {
					time.Sleep(tc.takes)
					_, _ = io.WriteString(w, theAnswer)
				})
			answer := send(t, address, tc.request)()
			if tc.answered {
				require.Contains(t, answer, theAnswer)
			} else {
				require.NotContains(t, answer, theAnswer)
			}
		})
	}
}

func TestServer_FinishesTheRequestsThatAreRunningWhenItStops(t *testing.T) {
	arrived, finish := make(chan struct{}), make(chan struct{})
	srv, address := start(t, config.ServerConfig{},
		func(w http.ResponseWriter, _ *http.Request) {
			close(arrived)
			<-finish
			_, _ = io.WriteString(w, theAnswer)
		})
	answer := send(t, address, aRequest)
	<-arrived

	var stop sync.WaitGroup
	stop.Go(func() { _ = srv.Shutdown(t.Context(), 0) })
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", address)
		if err == nil {
			_ = conn.Close()
		}
		return err != nil
	}, patience, 10*time.Millisecond)
	close(finish)
	require.Contains(t, answer(), theAnswer)
	stop.Wait()
}

func ask(srv *server.Server, path string) int {
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w.Code
}

func TestServer_SaysThatItStopsBeforeItDoes(t *testing.T) {
	const drainDelay = 5 * time.Second
	synctest.Test(t, func(t *testing.T) {
		checks := health.NewHandler(nil, nil)
		srv := server.New(server.Config{
			HealthHandler: checks, Logger: slog.New(slog.DiscardHandler),
		})
		checks.RegisterRoutes(srv.Router())
		require.Equal(t, http.StatusOK, ask(srv, "/healthz"))

		began := time.Now()
		var stop sync.WaitGroup
		stop.Go(func() { _ = srv.Shutdown(t.Context(), drainDelay) })
		synctest.Wait()
		require.Equal(t, http.StatusServiceUnavailable, ask(srv, "/healthz"))
		stop.Wait()
		require.Equal(t, drainDelay, time.Since(began))
	})
}

func TestServer_APathIsTheSameWithASlashTooMany(t *testing.T) {
	srv := server.New(server.Config{Logger: slog.New(slog.DiscardHandler)})
	srv.Router().Get("/v1/news", func(http.ResponseWriter, *http.Request) {})
	for path, status := range map[string]int{
		"/v1/news":   http.StatusOK,
		"/v1/news/":  http.StatusOK,
		"/v1//news":  http.StatusOK,
		"/v1/newsx/": http.StatusNotFound,
	} {
		require.Equal(t, status, ask(srv, path), path)
	}
}
