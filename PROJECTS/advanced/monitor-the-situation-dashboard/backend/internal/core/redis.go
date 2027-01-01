/*
AngelaMos | 2026
redis.go

Client for Redis with a pool of connections

NewRedis takes the address and the size of the pool from the configuration and
fails if Redis does not answer. With ContextTimeoutEnabled a command ends at
the deadline of its context. Without it, go-redis would only follow its own
timeouts. Cancelling the context does not end a command that waits for its
answer. Such a command goes on until the read timeout of go-redis, and is
repeated then. A Redis that hangs would hold up a request for 20 seconds that
way, so everybody who can do without an answer asks with RedisDeadline.

Key exports:
  Redis, NewRedis - The client, with Ping(), PoolStats() and Close()
  RedisDeadline - Context in which Redis has one second to answer

Connects to:
  config.go - RedisConfig has the address and the size of the pool
  main.go - creates it and gives the Client to whatever uses Redis
  ratelimit.go (middleware), store.go (snapshot), cached.go (enrich) - call
    RedisDeadline()
*/

package core

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

const (
	redisStartTimeout   = 5 * time.Second
	redisRequestTimeout = time.Second
)

type Redis struct {
	Client *redis.Client
}

func NewRedis(ctx context.Context, cfg config.RedisConfig) (*Redis, error) {
	opts, err := redis.ParseURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}

	opts.PoolSize = cfg.PoolSize
	opts.MinIdleConns = cfg.MinIdleConns
	opts.PoolTimeout = 30 * time.Second
	opts.ConnMaxIdleTime = 5 * time.Minute
	opts.ContextTimeoutEnabled = true

	client := redis.NewClient(opts)

	pingCtx, cancel := context.WithTimeout(ctx, redisStartTimeout)
	defer cancel()

	if err := client.Ping(pingCtx).Err(); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}

	return &Redis{Client: client}, nil
}

func RedisDeadline(
	ctx context.Context,
) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, redisRequestTimeout)
}

func (r *Redis) Close() error {
	if r.Client != nil {
		return r.Client.Close()
	}
	return nil
}

func (r *Redis) Ping(ctx context.Context) error {
	pingCtx, cancel := RedisDeadline(ctx)
	defer cancel()

	if err := r.Client.Ping(pingCtx).Err(); err != nil {
		return fmt.Errorf("redis ping failed: %w", err)
	}

	return nil
}

func (r *Redis) PoolStats() *redis.PoolStats {
	return r.Client.PoolStats()
}
