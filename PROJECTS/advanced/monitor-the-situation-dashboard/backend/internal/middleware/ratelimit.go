/*
AngelaMos | 2026
ratelimit.go

Middleware that limits how many requests a client can send

The requests are counted in Redis, or in memory if Redis refuses or needs more
than a second to answer. Every answer says how many are left. Above the limit it
is a 429 with the time to wait. All times are rounded up to whole seconds, or
who waits exactly as long as told would be refused again.

Key exports:
  RateLimiter, NewRateLimiter, RateLimitConfig - The same limit for everybody
  KeyByClientIP, KeyByIP - Count per address, behind proxies or without any
  PerWindow - Makes a limit

Connects to:
  clientip.go - ClientKey() has the address or the network of the client
  redis.go - RedisDeadline() ends the question to Redis
  main.go - puts a limit per address in front of all routes
*/

package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"sync"
	"time"

	redis_rate "github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

type RateLimitConfig struct {
	Limit   redis_rate.Limit
	KeyFunc func(*http.Request) string
}

type RateLimiter struct {
	limiter  *redis_rate.Limiter
	fallback *localLimiter
	config   RateLimitConfig
}

func NewRateLimiter(rdb *redis.Client, cfg RateLimitConfig) *RateLimiter {
	if cfg.KeyFunc == nil {
		cfg.KeyFunc = KeyByIP
	}

	return &RateLimiter{
		limiter:  redis_rate.NewLimiter(rdb),
		fallback: newLocalLimiter(),
		config:   cfg,
	}
}

func (rl *RateLimiter) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := rl.allow(r.Context(), rl.config.KeyFunc(r))

		setRateLimitHeaders(w, res, rl.config.Limit)

		if res.Allowed == 0 {
			writeRateLimitExceeded(w, res)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (rl *RateLimiter) allow(
	ctx context.Context,
	key string,
) *redis_rate.Result {
	ctx, cancel := core.RedisDeadline(ctx)
	defer cancel()

	res, err := rl.limiter.Allow(ctx, key, rl.config.Limit)
	if err != nil {
		return rl.fallback.allow(key, rl.config.Limit)
	}
	return res
}

func KeyByIP(r *http.Request) string {
	return KeyByClientIP(0)(r)
}

func KeyByClientIP(trustedHops int) func(*http.Request) string {
	return func(r *http.Request) string {
		return "ratelimit:ip:" + ClientKey(r, trustedHops)
	}
}

func setRateLimitHeaders(
	w http.ResponseWriter,
	res *redis_rate.Result,
	limit redis_rate.Limit,
) {
	h := w.Header()

	h.Set("X-RateLimit-Limit", strconv.Itoa(limit.Rate))
	h.Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
	reset := time.Now().Add(res.ResetAfter)
	h.Set("X-RateLimit-Reset",
		secondsRoundedUp(time.Duration(reset.UnixNano())))

	windowSecs := int(limit.Period.Seconds())
	h.Set("RateLimit-Policy", fmt.Sprintf(`%d;w=%d`, limit.Rate, windowSecs))
	h.Set(
		"RateLimit",
		fmt.Sprintf(`%d;t=%s`, res.Remaining, secondsRoundedUp(res.ResetAfter)),
	)
}

func secondsRoundedUp(d time.Duration) string {
	return strconv.FormatInt(
		int64((d+time.Second-time.Nanosecond)/time.Second), 10)
}

func writeRateLimitExceeded(w http.ResponseWriter, res *redis_rate.Result) {
	retryAfter := secondsRoundedUp(res.RetryAfter)

	w.Header().Set("Retry-After", retryAfter)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)

	response := map[string]any{
		"success": false,
		"error": map[string]any{
			"code": "RATE_LIMITED",
			"message": fmt.Sprintf(
				"Rate limit exceeded. Retry after %s seconds.",
				retryAfter,
			),
		},
	}

	//nolint:errcheck // best-effort response write
	_ = json.NewEncoder(w).Encode(response)
}

type limiterEntry struct {
	limiter    *rate.Limiter
	lastAccess time.Time
}

type localLimiter struct {
	mu      sync.Mutex
	entries map[string]*limiterEntry
}

const (
	cleanupInterval = 5 * time.Minute
	entryTTL        = 10 * time.Minute
)

func newLocalLimiter() *localLimiter {
	return &localLimiter{entries: make(map[string]*limiterEntry)}
}

func (l *localLimiter) forgetIdle() {
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.entries, func(_ string, entry *limiterEntry) bool {
		return time.Since(entry.lastAccess) > entryTTL
	})
	if len(l.entries) > 0 {
		time.AfterFunc(cleanupInterval, l.forgetIdle)
	}
}

func (l *localLimiter) limiterOf(
	key string,
	limit rate.Limit,
	burst int,
) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.entries) == 0 {
		time.AfterFunc(cleanupInterval, l.forgetIdle)
	}
	entry, isKnown := l.entries[key]
	if !isKnown {
		entry = &limiterEntry{limiter: rate.NewLimiter(limit, burst)}
		l.entries[key] = entry
	}
	entry.lastAccess = time.Now()
	return entry.limiter
}

func (l *localLimiter) allow(
	key string,
	limit redis_rate.Limit,
) *redis_rate.Result {
	ratePerSec := float64(limit.Rate) / limit.Period.Seconds()
	limiter := l.limiterOf(key, rate.Limit(ratePerSec), limit.Burst)

	untilNext := time.Duration(float64(time.Second) / ratePerSec)
	result := &redis_rate.Result{
		Limit:      limit,
		RetryAfter: untilNext,
		ResetAfter: untilNext,
	}
	if limiter.Allow() {
		result.Allowed = 1
		result.RetryAfter = -1
	}
	result.Remaining = max(0, int(limiter.Tokens()))
	return result
}

func PerWindow(rate, burst int, window time.Duration) redis_rate.Limit {
	if window <= 0 {
		window = time.Minute
	}
	return redis_rate.Limit{
		Rate:   rate,
		Burst:  burst,
		Period: window,
	}
}
