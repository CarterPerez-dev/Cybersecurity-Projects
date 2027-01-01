/*
©AngelaMos | 2026
redis.go

Connection pool for Redis, for everything in the backend that needs it

NewRedis fails unless Redis answers. After that nobody waits for it for long,
because visitors do, and everybody who asks can do without an answer. A command
gives up after a second, and Redis then counts as away: every further command
fails at once with ErrRedisAway, until a ping in the background is answered.
ContextTimeoutEnabled is set because go-redis would otherwise ignore that
second.

Key exports:
  Redis, NewRedis - The pool, and what opens it
  ErrRedisAway - Redis was not asked, because it did not answer before

Connects to:
  main.go (canary) - opens it and passes its client on
  service.go (event), ratelimit.go, verifier.go - work with that client
  handler.go (health) - calls Ping() for /readyz
  config.go - RedisConfig has the URL and the size of the pool
*/

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
)

const (
	redisPingTimeout = 5 * time.Second
	redisPingPause   = time.Second
	redisPatience    = time.Second
)

var ErrRedisAway = errors.New("redis is away")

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
	opts.ConnMaxIdleTime = 5 * time.Minute
	opts.ContextTimeoutEnabled = true

	direct := redis.NewClient(opts)
	if err := pingRedis(ctx, direct); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}

	impatient := direct.WithTimeout(redisPatience)
	impatient.AddHook(&redisWatch{direct: direct})
	return &Redis{Client: impatient}, nil
}

func pingRedis(ctx context.Context, client *redis.Client) error {
	ctx, cancel := context.WithTimeout(ctx, redisPingTimeout)
	defer cancel()
	return client.Ping(ctx).Err()
}

func (r *Redis) Close() error {
	return r.Client.Close()
}

func (r *Redis) Ping(ctx context.Context) error {
	if err := r.Client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis ping failed: %w", err)
	}
	return nil
}

type redisWatch struct {
	direct *redis.Client
	outage atomic.Pointer[error]
}

func (w *redisWatch) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (w *redisWatch) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		return w.run(ctx, func(ctx context.Context) error {
			return next(ctx, cmd)
		})
	}
}

func (w *redisWatch) ProcessPipelineHook(
	next redis.ProcessPipelineHook,
) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return w.run(ctx, func(ctx context.Context) error {
			return next(ctx, cmds)
		})
	}
}

func (w *redisWatch) run(
	caller context.Context,
	command func(context.Context) error,
) error {
	if outage := w.outage.Load(); outage != nil {
		return fmt.Errorf("%w: %w", ErrRedisAway, *outage)
	}
	ctx, cancel := context.WithTimeout(caller, redisPatience)
	defer cancel()
	err := command(ctx)
	if isAnswer(err) || hasGivenUp(caller) {
		return err
	}
	if w.outage.CompareAndSwap(nil, &err) {
		slog.WarnContext(caller, "redis is away, going on without it",
			"error", err)
		go w.waitUntilItAnswers(context.WithoutCancel(caller))
	}
	return err
}

func isAnswer(err error) bool {
	var reply redis.Error
	return err == nil || errors.As(err, &reply)
}

func hasGivenUp(caller context.Context) bool {
	deadline, limited := caller.Deadline()
	return caller.Err() != nil || limited && time.Until(deadline) <= 0
}

func (w *redisWatch) waitUntilItAnswers(ctx context.Context) {
	for {
		err := pingRedis(ctx, w.direct)
		if err == nil {
			w.outage.Store(nil)
			slog.InfoContext(ctx, "redis answers again")
			return
		}
		if errors.Is(err, redis.ErrClosed) {
			return
		}
		time.Sleep(redisPingPause)
	}
}
