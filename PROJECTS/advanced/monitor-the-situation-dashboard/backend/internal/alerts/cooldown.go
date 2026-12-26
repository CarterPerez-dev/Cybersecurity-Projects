// ©AngelaMos | 2026
// cooldown.go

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

// CooldownStore takes the keys of a whole batch, so that a slow store delays a
// batch only once.
type CooldownStore interface {
	TryAcquire(
		ctx context.Context,
		keys []string,
		ttl time.Duration,
	) (acquired []string)
	Shorten(ctx context.Context, keys []string, ttl time.Duration)
}

// While Redis does not answer, the cooldowns are kept in memory: an alert has
// to go out then, but not once for every price tick that matches.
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
	// Without WithoutCancel, a server that stops would look like a Redis that
	// failed, and every alert on cooldown would count as due.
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
