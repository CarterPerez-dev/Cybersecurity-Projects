/*
©AngelaMos | 2026
ratelimit.go

Limits how many requests a client can send

The counters are in Redis. While Redis is away, the same limits are counted in
the memory of this process, which forgets a client once its whole budget is
back. A client over the limit gets a 429 with Retry-After.

Key exports:
  RateLimiter, NewRateLimiter, RateLimitConfig - One limit, as a middleware
  KeyByIP - Counts an IPv4 address or an IPv6 /64 as one client
  PerMinute, PerHour, PerWindow - Make a limit from a rate and a burst

Connects to:
  main.go (canary) - has one limit for /api and two more for new tokens
  redis.go - its client fails at once while Redis is away
  realip.go - ClientNetwork() tells the clients apart
*/

package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	redis_rate "github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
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
	return &RateLimiter{
		limiter:  redis_rate.NewLimiter(rdb),
		fallback: newLocalLimiter(cfg.Limit),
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
	res, err := rl.limiter.Allow(ctx, key, rl.config.Limit)
	if err != nil {
		return rl.fallback.allow(key)
	}
	return res
}

func KeyByIP(r *http.Request) string {
	return "ratelimit:ip:" + ClientNetwork(r)
}

func setRateLimitHeaders(
	w http.ResponseWriter,
	res *redis_rate.Result,
	limit redis_rate.Limit,
) {
	h := w.Header()

	h.Set("X-RateLimit-Limit", strconv.Itoa(limit.Rate))
	h.Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
	h.Set("X-RateLimit-Reset", strconv.FormatInt(
		time.Now().Add(res.ResetAfter).Unix(), 10,
	))

	windowSecs := int(limit.Period.Seconds())
	h.Set("RateLimit-Policy", fmt.Sprintf(`%d;w=%d`, limit.Rate, windowSecs))
	h.Set(
		"RateLimit",
		fmt.Sprintf(`%d;t=%d`, res.Remaining, int(res.ResetAfter.Seconds())),
	)
}

func writeRateLimitExceeded(w http.ResponseWriter, res *redis_rate.Result) {
	retryAfter := max(1, int(math.Ceil(res.RetryAfter.Seconds())))

	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)

	response := map[string]any{
		"success": false,
		"error": map[string]any{
			"code": "RATE_LIMITED",
			"message": fmt.Sprintf(
				"Rate limit exceeded. Retry after %d seconds.",
				retryAfter,
			),
		},
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode rate-limit response", "error", err)
	}
}

const forgetInterval = 5 * time.Minute

type localLimiter struct {
	limit   redis_rate.Limit
	mu      sync.Mutex
	budgets map[string]*rate.Limiter
}

func newLocalLimiter(limit redis_rate.Limit) *localLimiter {
	return &localLimiter{
		limit:   limit,
		budgets: make(map[string]*rate.Limiter),
	}
}

func (l *localLimiter) allow(key string) *redis_rate.Result {
	budget := l.budgetOf(key)
	allowed := budget.Allow()
	left := budget.Tokens()
	res := &redis_rate.Result{
		Limit:      l.limit,
		Remaining:  int(left),
		RetryAfter: -1,
		ResetAfter: l.timeToEarn(float64(l.limit.Burst) - left),
	}
	if allowed {
		res.Allowed = 1
	} else {
		res.RetryAfter = l.timeToEarn(1 - left)
	}
	return res
}

func (l *localLimiter) budgetOf(key string) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if budget, ok := l.budgets[key]; ok {
		return budget
	}
	if len(l.budgets) == 0 {
		time.AfterFunc(forgetInterval, l.forgetWholeBudgets)
	}
	perSecond := float64(l.limit.Rate) / l.limit.Period.Seconds()
	budget := rate.NewLimiter(rate.Limit(perSecond), l.limit.Burst)
	l.budgets[key] = budget
	return budget
}

func (l *localLimiter) forgetWholeBudgets() {
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.budgets, func(_ string, budget *rate.Limiter) bool {
		return budget.Tokens() >= float64(l.limit.Burst)
	})
	if len(l.budgets) > 0 {
		time.AfterFunc(forgetInterval, l.forgetWholeBudgets)
	}
}

func (l *localLimiter) timeToEarn(requests float64) time.Duration {
	return time.Duration(
		requests / float64(l.limit.Rate) * float64(l.limit.Period),
	)
}

func PerWindow(window time.Duration, rate, burst int) redis_rate.Limit {
	return redis_rate.Limit{
		Rate:   rate,
		Burst:  burst,
		Period: window,
	}
}

func PerMinute(rate, burst int) redis_rate.Limit {
	return PerWindow(time.Minute, rate, burst)
}

func PerHour(rate, burst int) redis_rate.Limit {
	return PerWindow(time.Hour, rate, burst)
}
