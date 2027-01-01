/*
©AngelaMos | 2026
ratelimit_test.go

Tests for the limit of requests per client, without a Redis that counts

Tests:
  A Redis that hangs holds up a request for about a second, and the limit holds
  Requests that come at the same time are counted one by one
  Every answer has the limit, the number of requests that are left, and the time
    of the next one
  Who waits as long as an answer says gets in again, and waits at most a second
    too long
  The times come from Redis if it has answered
  Each address has a limit of its own, and learns how long it has to wait

Connects to:
  ratelimit.go - the code under test
  silent_redis.go - is the Redis that hangs, or only has one answer
*/

package middleware_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	visitor        = "192.0.2.1:1234"
	anotherVisitor = "198.51.100.7:1234"
)

func limited(rdb *redis.Client, burst int) http.Handler {
	return middleware.NewRateLimiter(rdb, middleware.RateLimitConfig{
		Limit: middleware.PerWindow(1, burst, time.Hour),
	}).Handler(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
}

func withoutRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{})
	require.NoError(t, rdb.Close())
	return rdb
}

func request(h http.Handler, address string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	r.RemoteAddr = address
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRateLimiter_ASilentRedisHoldsUpNobodyForLong(t *testing.T) {
	const belowTheTimeoutsOfTheClient = 4 * time.Second
	client, err := core.NewRedis(t.Context(), config.RedisConfig{
		URL: testdb.NewSilentRedis(t, nil).URL,
	})
	require.NoError(t, err)
	defer client.Close()

	h := limited(client.Client, 1)
	for _, status := range []int{http.StatusOK, http.StatusTooManyRequests} {
		started := time.Now()
		require.Equal(t, status, request(h, visitor).Code)
		require.Less(t, time.Since(started), belowTheTimeoutsOfTheClient)
	}
}

func TestRateLimiter_CountsRequestsThatComeTogether(t *testing.T) {
	const requests, burst = 40, 10
	h := limited(withoutRedis(t), burst)
	statuses := make([]int, requests)
	var visitors sync.WaitGroup
	for i := range statuses {
		visitors.Go(func() { statuses[i] = request(h, visitor).Code })
	}
	visitors.Wait()

	count := map[int]int{}
	for _, status := range statuses {
		count[status]++
	}
	require.Equal(t, map[int]int{
		http.StatusOK:              burst,
		http.StatusTooManyRequests: requests - burst,
	}, count)
}

func TestRateLimiter_EveryAnswerSaysHowManyAreLeft(t *testing.T) {
	const burst = 2
	h := limited(withoutRedis(t), burst)
	for _, left := range []string{"1", "0", "0"} {
		headers := request(h, visitor).Header()
		require.Equal(t, "1", headers.Get("X-RateLimit-Limit"))
		require.Equal(t, left, headers.Get("X-RateLimit-Remaining"))
		require.Equal(t, "1;w=3600", headers.Get("RateLimit-Policy"))
		require.Equal(t, left+";t=3600", headers.Get("RateLimit"))
		next, err := strconv.ParseInt(
			headers.Get("X-RateLimit-Reset"), 10, 64)
		require.NoError(t, err)
		require.WithinDuration(t,
			time.Now().Add(time.Hour), time.Unix(next, 0), time.Minute)
	}
}

func seconds(t *testing.T, number string) time.Duration {
	t.Helper()
	n, err := strconv.ParseInt(number, 10, 64)
	require.NoError(t, err)
	return time.Duration(n) * time.Second
}

func TestRateLimiter_WhoWaitsAsLongAsToldGetsInAgain(t *testing.T) {
	waits := map[string]func(*testing.T, http.Header) time.Duration{
		"Retry-After": func(t *testing.T, h http.Header) time.Duration {
			return seconds(t, h.Get("Retry-After"))
		},
		"RateLimit": func(t *testing.T, h http.Header) time.Duration {
			return seconds(t, strings.TrimPrefix(h.Get("RateLimit"), "0;t="))
		},
		"X-RateLimit-Reset": func(t *testing.T, h http.Header) time.Duration {
			return time.Until(time.Unix(0, 0).Add(
				seconds(t, h.Get("X-RateLimit-Reset"))))
		},
	}
	for _, perMinute := range []int{120, 100, 60, 45, 40, 30, 7} {
		for header, told := range waits {
			t.Run(fmt.Sprint(header, " at ", perMinute), func(t *testing.T) {
				h := middleware.NewRateLimiter(withoutRedis(t),
					middleware.RateLimitConfig{
						Limit: middleware.PerWindow(perMinute, 1, time.Minute),
					}).Handler(http.NotFoundHandler())
				synctest.Test(t, func(t *testing.T) {
					const lateInASecond = 700 * time.Millisecond
					time.Sleep(lateInASecond)
					require.Equal(t,
						http.StatusNotFound, request(h, visitor).Code)
					refused := request(h, visitor)
					require.Equal(t, http.StatusTooManyRequests, refused.Code)

					wait := told(t, refused.Header())
					require.Less(t, wait,
						time.Minute/time.Duration(perMinute)+time.Second)
					time.Sleep(wait)
					require.Equal(t,
						http.StatusNotFound, request(h, visitor).Code)
				})
			})
		}
	}
}

func TestRateLimiter_PassesOnTheWaitThatRedisNames(t *testing.T) {
	const refusal = "*4\r\n:0\r\n:0\r\n$3\r\n1.2\r\n$4\r\n23.8"
	client, err := core.NewRedis(t.Context(), config.RedisConfig{
		URL: testdb.NewSilentRedis(t,
			map[string]string{"EVALSHA": refusal}).URL,
	})
	require.NoError(t, err)
	defer client.Close()

	refused := request(limited(client.Client, 1), visitor)
	require.Equal(t, http.StatusTooManyRequests, refused.Code)
	require.Equal(t, "2", refused.Header().Get("Retry-After"))
	require.Equal(t, "0;t=24", refused.Header().Get("RateLimit"))
}

func TestRateLimiter_LimitsEachAddressAndSaysHowLongToWait(t *testing.T) {
	h := limited(withoutRedis(t), 1)
	require.Equal(t, http.StatusOK, request(h, visitor).Code)
	require.Equal(t, http.StatusOK, request(h, anotherVisitor).Code)

	refused := request(h, visitor)
	require.Equal(t, http.StatusTooManyRequests, refused.Code)
	seconds, err := strconv.Atoi(refused.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.InDelta(t, time.Hour.Seconds(), seconds, 60)
	require.Equal(t,
		"application/json", refused.Header().Get("Content-Type"))
	require.JSONEq(t, `{"success":false,"error":{"code":"RATE_LIMITED",
		"message":"Rate limit exceeded. Retry after `+
		strconv.Itoa(seconds)+` seconds."}}`, refused.Body.String())
}
