/*
©AngelaMos | 2026
cooldown.go

Cooldowns that keep the same alert from going out again and again

Each cooldown is a Redis key that expires. TryAcquire starts the cooldowns of
a whole batch in one round trip and returns the keys that had none running. If
Redis fails or does not answer within two seconds, the cooldowns are kept in
memory. Alerts still go out then, but not at every event that matches.

Key exports:
  CooldownStore - What the engine needs: TryAcquire() and Shorten()
  RedisCooldown - CooldownStore on Redis with the fallback in memory

Connects to:
  engine.go - acquires cooldowns before a send and shortens them if it fails
  main.go - creates the store with the Redis client
*/

package alerts

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const answerTimeout = 2 * time.Second

type CooldownStore interface {
	TryAcquire(
		ctx context.Context,
		keys []string,
		ttl time.Duration,
	) (acquired []string)
	Shorten(ctx context.Context, keys []string, ttl time.Duration)
}

type RedisCooldown struct {
	rdb *redis.Client

	mu     sync.Mutex
	memory map[string]time.Time
}

func NewRedisCooldown(rdb *redis.Client) *RedisCooldown {
	return &RedisCooldown{rdb: rdb, memory: make(map[string]time.Time)}
}

func (c *RedisCooldown) TryAcquire(
	ctx context.Context,
	keys []string,
	ttl time.Duration,
) []string {
	if ttl <= 0 {
		return keys
	}
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), answerTimeout)
	defer cancel()

	keys = c.notInMemory(keys)
	answers := make([]*redis.BoolCmd, len(keys))
	if _, err := c.rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, key := range keys {
			answers[i] = pipe.SetNX(ctx, key, "1", ttl)
		}
		return nil
	}); err != nil {
		slog.Warn("alerts: redis failed, cooldown kept in memory", "err", err)
		c.keepInMemory(keys, ttl)
		return keys
	}

	acquired := make([]string, 0, len(keys))
	for i, key := range keys {
		if answers[i].Val() {
			acquired = append(acquired, key)
		}
	}
	return acquired
}

func (c *RedisCooldown) Shorten(
	ctx context.Context,
	keys []string,
	ttl time.Duration,
) {
	c.shortenInMemory(keys, ttl)
	if _, err := c.rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for _, key := range keys {
			pipe.ExpireLT(ctx, key, ttl)
		}
		return nil
	}); err != nil {
		slog.Warn("alerts: shorten cooldown failed", "err", err)
	}
}

func (c *RedisCooldown) notInMemory(keys []string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(c.memory, func(_ string, end time.Time) bool {
		return !end.After(now)
	})
	return slices.DeleteFunc(slices.Clone(keys), func(key string) bool {
		_, kept := c.memory[key]
		return kept
	})
}

func (c *RedisCooldown) keepInMemory(keys []string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range keys {
		c.memory[key] = time.Now().Add(ttl)
	}
}

func (c *RedisCooldown) shortenInMemory(keys []string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := time.Now().Add(ttl)
	for _, key := range keys {
		if c.memory[key].After(end) {
			c.memory[key] = end
		}
	}
}
