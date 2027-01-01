/*
©AngelaMos | 2026
testredis.go

Redis in the memory of a test, which can be told to hang

Start returns the client that the backend has in production, connected to a
miniredis. After Freeze the server still takes connections and commands, but it
answers none of them until Thaw.

Key exports:
  Start - The client, and the server behind it
  Server - miniredis with Freeze() and Thaw()

Connects to:
  redis.go - NewRedis() makes the client
  redis_test.go (core), ratelimit_test.go, verifier_test.go, service_test.go
    (event) - need a Redis that hangs, among other things
  integration_test.go (canary), integration_test.go (event), e2e_test.go
    (server) - connect their backend to it
*/

package testredis

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
)

type Server struct {
	*miniredis.Miniredis
	mu     sync.Mutex
	thawed chan struct{}
}

func Start(t *testing.T) (*core.Redis, *Server) {
	t.Helper()
	s := &Server{Miniredis: miniredis.RunT(t)}
	s.Server().SetPreHook(s.waitUntilThawed)
	t.Cleanup(s.Thaw)
	rdb, err := core.NewRedis(
		context.Background(),
		config.RedisConfig{URL: "redis://" + s.Addr()},
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := rdb.Close(); !errors.Is(err, redis.ErrClosed) {
			require.NoError(t, err)
		}
	})
	return rdb, s
}

func (s *Server) Freeze() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.thawed == nil {
		s.thawed = make(chan struct{})
	}
}

func (s *Server) Thaw() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.thawed != nil {
		close(s.thawed)
		s.thawed = nil
	}
}

func (s *Server) waitUntilThawed(*server.Peer, string, ...string) bool {
	s.mu.Lock()
	thawed := s.thawed
	s.mu.Unlock()
	if thawed != nil {
		<-thawed
	}
	return false
}
