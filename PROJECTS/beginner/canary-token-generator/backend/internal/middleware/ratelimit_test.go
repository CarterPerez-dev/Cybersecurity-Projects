/*
©AngelaMos | 2026
ratelimit_test.go

Tests for the rate limits, with Redis and without it

A request is earned back in an hour or on the clock of synctest, so the outcome
does not depend on how fast the machine is.

Tests:
  The budget is in Redis, so two limiters with the same key share it
  Without Redis the same limit holds, also for requests that come together
  Both answer with the same headers, and with how long to wait
  Whoever waits for that long gets through, and a pause gives nothing extra
  A Redis that hangs holds up one request for a moment, and nobody after that
  Another User-Agent does not give anybody a new budget
  Two IPv4 addresses are two clients, and so are two IPv6 networks
  All addresses of an IPv6 /64 are the same client

Connects to:
  ratelimit.go - the code under test
  testredis.go - has the Redis that hangs
  fingerprint_test.go, realip_test.go - have newRequest() and proxyPeer
  logging_test.go - has answerWith()
  integration_test.go (canary) - tests the limits of the real routes
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	redis_rate "github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testredis"
)

const (
	oneClient     = "192.0.2.1:1234"
	anotherClient = "198.51.100.7:1234"
)

func limited(
	rdb *redis.Client,
	limit redis_rate.Limit,
	next http.Handler,
) http.Handler {
	return middleware.NewRateLimiter(rdb, middleware.RateLimitConfig{
		Limit:   limit,
		KeyFunc: middleware.KeyByIP,
	}).Handler(next)
}

func withoutRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{})
	require.NoError(t, rdb.Close())
	return rdb
}

func send(h http.Handler, client string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRequest(client, nil))
	return w
}

func seconds(t *testing.T, w *httptest.ResponseRecorder, header string) int {
	t.Helper()
	n, err := strconv.Atoi(w.Header().Get(header))
	require.NoError(t, err, header)
	return n
}

func TestRateLimiter_CountsInRedis(t *testing.T) {
	t.Parallel()
	rdb, _ := testredis.Start(t)
	limit := middleware.PerHour(1, 1)
	before := limited(rdb.Client, limit, answerWith(http.StatusOK))
	afterRestart := limited(rdb.Client, limit, answerWith(http.StatusOK))

	require.Equal(t, http.StatusOK, send(before, oneClient).Code)
	require.Equal(
		t, http.StatusTooManyRequests, send(afterRestart, oneClient).Code,
	)
	require.Equal(t, http.StatusOK, send(afterRestart, anotherClient).Code)
}

func TestRateLimiter_LimitsEachClientWithoutRedis(t *testing.T) {
	t.Parallel()
	h := limited(
		withoutRedis(t),
		middleware.PerHour(1, 2),
		answerWith(http.StatusOK),
	)

	require.Equal(t, http.StatusOK, send(h, oneClient).Code)
	require.Equal(t, http.StatusOK, send(h, oneClient).Code)
	require.Equal(t, http.StatusTooManyRequests, send(h, oneClient).Code)
	require.Equal(t, http.StatusOK, send(h, anotherClient).Code)
}

func TestRateLimiter_CountsRequestsThatComeTogether(t *testing.T) {
	t.Parallel()
	const requests, burst = 40, 10
	h := limited(
		withoutRedis(t),
		middleware.PerHour(1, burst),
		answerWith(http.StatusOK),
	)
	statuses := make([]int, requests)
	var clients sync.WaitGroup
	for i := range statuses {
		clients.Go(func() { statuses[i] = send(h, oneClient).Code })
	}
	clients.Wait()

	count := map[int]int{}
	for _, status := range statuses {
		count[status]++
	}
	require.Equal(t, map[int]int{
		http.StatusOK:              burst,
		http.StatusTooManyRequests: requests - burst,
	}, count)
}

func TestRateLimiter_AnswersTheSameWithAndWithoutRedis(t *testing.T) {
	t.Parallel()
	const slowMachine = 60
	rdb, _ := testredis.Start(t)
	limit := middleware.PerHour(1, 2)
	withIt := limited(rdb.Client, limit, answerWith(http.StatusOK))
	without := limited(withoutRedis(t), limit, answerWith(http.StatusOK))

	for _, status := range []int{
		http.StatusOK, http.StatusOK, http.StatusTooManyRequests,
	} {
		fromRedis := send(withIt, oneClient)
		fromMemory := send(without, oneClient)
		require.Equal(t, status, fromRedis.Code)
		require.Equal(t, status, fromMemory.Code)
		for _, header := range []string{
			"X-RateLimit-Limit", "X-RateLimit-Remaining", "RateLimit-Policy",
		} {
			require.NotEmpty(t, fromRedis.Header().Get(header), header)
			require.Equal(
				t,
				fromRedis.Header().Get(header),
				fromMemory.Header().Get(header),
				header,
			)
		}
		require.InDelta(
			t,
			seconds(t, fromRedis, "X-RateLimit-Reset"),
			seconds(t, fromMemory, "X-RateLimit-Reset"),
			slowMachine,
		)
		if status != http.StatusTooManyRequests {
			continue
		}
		for _, refusal := range []*httptest.ResponseRecorder{
			fromRedis, fromMemory,
		} {
			wait := seconds(t, refusal, "Retry-After")
			require.InDelta(t, time.Hour.Seconds(), wait, slowMachine)
			require.JSONEq(t, `{"success":false,"error":{
				"code":"RATE_LIMITED",
				"message":"Rate limit exceeded. Retry after `+
				strconv.Itoa(wait)+` seconds."}}`, refusal.Body.String())
		}
	}
}

func TestRateLimiter_WhoeverWaitsAsToldGetsThrough(t *testing.T) {
	rdb := withoutRedis(t)
	synctest.Test(t, func(t *testing.T) {
		h := limited(rdb, middleware.PerMinute(7, 1), answerWith(http.StatusOK))
		require.Equal(t, http.StatusOK, send(h, oneClient).Code)
		refused := send(h, oneClient)
		require.Equal(t, http.StatusTooManyRequests, refused.Code)
		wait := time.Duration(seconds(t, refused, "Retry-After")) * time.Second

		time.Sleep(wait)

		require.Equal(t, http.StatusOK, send(h, oneClient).Code)
		require.Less(t, wait, 10*time.Second)
	})
}

func TestRateLimiter_APauseGivesNothingExtra(t *testing.T) {
	const pause, earned = 25 * time.Minute, 2
	rdb := withoutRedis(t)
	synctest.Test(t, func(t *testing.T) {
		h := limited(rdb, middleware.PerHour(5, 5), answerWith(http.StatusOK))
		allowedOfTen := func() int {
			allowed := 0
			for range 10 {
				if send(h, oneClient).Code == http.StatusOK {
					allowed++
				}
			}
			return allowed
		}
		require.Equal(t, 5, allowedOfTen())

		time.Sleep(pause)

		require.Equal(t, earned, allowedOfTen())
	})
}

func TestRateLimiter_ARedisThatHangsHoldsUpOneRequest(t *testing.T) {
	t.Parallel()
	const (
		limitsPerRequest = 3
		whatGoRedisWaits = 5 * time.Second
	)
	rdb, server := testredis.Start(t)
	var h http.Handler = answerWith(http.StatusOK)
	for range limitsPerRequest {
		h = limited(rdb.Client, middleware.PerHour(1, 2), h)
	}
	server.Freeze()
	start := time.Now()

	for _, status := range []int{
		http.StatusOK, http.StatusOK, http.StatusTooManyRequests,
	} {
		require.Equal(t, status, send(h, oneClient).Code)
	}

	require.Less(t, time.Since(start), whatGoRedisWaits)
}

func keyFor(ip, userAgent string) string {
	return middleware.KeyByIP(newRequest(proxyPeer, map[string]string{
		"X-Forwarded-For": ip,
		"User-Agent":      userAgent,
	}))
}

func TestKeyByIP_IgnoresTheUserAgent(t *testing.T) {
	require.Equal(
		t,
		keyFor("203.0.113.9", "agent-1"),
		keyFor("203.0.113.9", "agent-2"),
		"a header the caller picks must not open a fresh bucket",
	)
}

func TestKeyByIP_SeparatesClients(t *testing.T) {
	require.NotEqual(
		t,
		keyFor("203.0.113.9", "agent"),
		keyFor("203.0.113.10", "agent"),
	)
	require.NotEqual(
		t,
		keyFor("2001:db8:0:1::1", "agent"),
		keyFor("2001:db8:0:2::1", "agent"),
	)
}

func TestKeyByIP_IPv6NeighboursShareOneBucket(t *testing.T) {
	require.Equal(
		t,
		keyFor("2001:db8:0:1::1", "agent"),
		keyFor("2001:db8:0:1:ffff::2", "agent"),
	)
}
