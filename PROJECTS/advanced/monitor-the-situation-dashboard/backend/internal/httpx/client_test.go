/*
©AngelaMos | 2026
client_test.go

Tests for the HTTP client, against local servers that refuse, fail or answer

Tests:
  The rate limit holds up requests that come too fast
  A 5xx is repeated, a 400 is not, and with OneAttempt nothing is
  A 429 is repeated after the time that the server names
  If that is too long, requests fail at once until then or for an hour
  Requests also fail at once while the circuit breaker is open
  The keys are sent, and the user agent says where to reach the project
  GetBytes refuses an answer above its limit

Connects to:
  client.go - the code under test
*/

package httpx_test

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

func TestClient_GetJSONHonorsRateLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name:                     "test",
		BaseURL:                  srv.URL,
		Rate:                     rate.Every(50 * time.Millisecond),
		Burst:                    1,
		ConsecutiveFailureBudget: 5,
		BreakerTimeout:           time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	start := time.Now()
	for i := 0; i < 3; i++ {
		var out struct {
			Ok bool `json:"ok"`
		}
		require.NoError(t, c.GetJSON(ctx, "/", nil, &out))
		require.True(t, out.Ok)
	}
	require.GreaterOrEqual(t, time.Since(start), 100*time.Millisecond)
	require.EqualValues(t, 3, hits.Load())
}

func TestClient_RetriesOn429WithRetryAfter(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name:                     "retry",
		BaseURL:                  srv.URL,
		Rate:                     rate.Inf,
		Burst:                    10,
		ConsecutiveFailureBudget: 5,
		BreakerTimeout:           time.Second,
		MaxRetryElapsed:          3 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var out struct {
		Ok bool `json:"ok"`
	}
	start := time.Now()
	require.NoError(t, c.GetJSON(ctx, "/", nil, &out))
	require.GreaterOrEqual(t, time.Since(start), time.Second)
	require.True(t, out.Ok)
	require.EqualValues(t, 2, hits.Load())
}

func newRefusingServer(
	t *testing.T,
	refusals int32,
	retryAfter string,
) (srv *httptest.Server, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv = httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) > refusals {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}),
	)
	t.Cleanup(srv.Close)
	return srv, hits
}

func TestClient_FailsAtOnceWhileTheUpstreamRefusesRequests(t *testing.T) {
	const always = math.MaxInt32
	for name, tc := range map[string]struct {
		retryAfter string
		pause      time.Duration
	}{
		"for a minute":   {"70", 70 * time.Second},
		"until midnight": {"54000", time.Hour},
		"for ages":       {"99999999999999", time.Hour},
		"until a date": {
			time.Now().UTC().AddDate(1, 0, 0).Format(http.TimeFormat),
			time.Hour,
		},
		"without saying when": {"", 5 * time.Minute},
		"until a date gone by": {
			time.Now().UTC().AddDate(-1, 0, 0).Format(http.TimeFormat),
			5 * time.Minute,
		},
		"for less than nothing": {"-60", 5 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			srv, hits := newRefusingServer(t, always, tc.retryAfter)
			c := httpx.New(httpx.Config{
				Name: "refused", BaseURL: srv.URL, Rate: rate.Inf,
			})
			ctx, cancel := context.WithTimeout(
				context.Background(), 20*time.Second)
			defer cancel()

			for range 2 {
				var out struct{}
				var refusal *httpx.RateLimitError
				require.ErrorAs(t, c.GetJSON(ctx, "/", nil, &out), &refusal)
				require.WithinDuration(t,
					time.Now().Add(tc.pause), refusal.Until, 20*time.Second)
				require.EqualValues(t, 1, hits.Load())
			}
		})
	}
}

func TestClient_AsksAgainOnceTheRefusalIsOver(t *testing.T) {
	srv, hits := newRefusingServer(t, 1, "1")
	c := httpx.New(httpx.Config{
		Name:            "recovers",
		BaseURL:         srv.URL,
		Rate:            rate.Inf,
		MaxRetryElapsed: 100 * time.Millisecond,
	})

	var out struct{}
	require.Error(t, c.GetJSON(context.Background(), "/", nil, &out))
	require.Eventually(t, func() bool {
		return c.GetJSON(context.Background(), "/", nil, &out) == nil
	}, 20*time.Second, 50*time.Millisecond)
	require.EqualValues(t, 2, hits.Load())
}

func TestClient_FailsAtOnceWhileTheBreakerIsOpen(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	c := httpx.New(httpx.Config{
		Name:                     "gone",
		BaseURL:                  gone.URL,
		Rate:                     rate.Inf,
		ConsecutiveFailureBudget: 1,
		BreakerTimeout:           time.Hour,
		MaxRetryElapsed:          time.Hour,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var out struct{}
	for range 2 {
		require.ErrorIs(t,
			c.GetJSON(ctx, "/", nil, &out), gobreaker.ErrOpenState)
	}
}

func TestClient_RetriesOn5xx(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) < 3 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name:                     "5xx",
		BaseURL:                  srv.URL,
		Rate:                     rate.Inf,
		Burst:                    10,
		ConsecutiveFailureBudget: 10,
		BreakerTimeout:           time.Second,
		MaxRetryElapsed:          5 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var out struct {
		Ok bool `json:"ok"`
	}
	require.NoError(t, c.GetJSON(ctx, "/", nil, &out))
	require.EqualValues(t, 3, hits.Load())
}

func TestClient_PermanentErrorOn4xx(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`bad`))
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name:                     "perm",
		BaseURL:                  srv.URL,
		Rate:                     rate.Inf,
		Burst:                    10,
		ConsecutiveFailureBudget: 10,
		BreakerTimeout:           time.Second,
		MaxRetryElapsed:          3 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var out struct{}
	err := c.GetJSON(ctx, "/", nil, &out)
	require.Error(t, err)
	require.EqualValues(t, 1, hits.Load())
}

func TestClient_AddsBearerAndAPIKeyHeaders(t *testing.T) {
	var bearer, apiKey, ua string
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearer = r.Header.Get("Authorization")
			apiKey = r.Header.Get("X-Custom-Key")
			ua = r.Header.Get("User-Agent")
			_, _ = w.Write([]byte(`{}`))
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name:                     "headers",
		BaseURL:                  srv.URL,
		BearerToken:              "bearer-abc",
		APIKey:                   "key-xyz",
		APIKeyHeader:             "X-Custom-Key",
		UserAgent:                "monitor-test/1.0",
		Rate:                     rate.Inf,
		Burst:                    1,
		ConsecutiveFailureBudget: 5,
		BreakerTimeout:           time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	var out struct{}
	require.NoError(t, c.GetJSON(ctx, "/", nil, &out))
	require.Equal(t, "Bearer bearer-abc", bearer)
	require.Equal(t, "key-xyz", apiKey)
	require.Equal(t, "monitor-test/1.0", ua)
}

func TestClient_SaysWhereToReachTheProject(t *testing.T) {
	agent := make(chan string, 1)
	srv := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			agent <- r.UserAgent()
		}),
	)
	defer srv.Close()

	c := httpx.New(httpx.Config{
		Name: "agent", BaseURL: srv.URL, Rate: rate.Inf,
	})
	resp, err := c.Get(t.Context(), "/", nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Regexp(t,
		`^monitor-the-situation/\S+ \(\+https://github\.com/\S+\)$`, <-agent)
}

func TestClient_DoesNotRepeatARequestWithOneAttempt(t *testing.T) {
	for _, status := range []int{
		http.StatusForbidden,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.WriteHeader(status)
				}),
			)
			defer srv.Close()

			c := httpx.New(httpx.Config{
				Name:            "once",
				BaseURL:         srv.URL,
				Rate:            rate.Inf,
				MaxRetryElapsed: httpx.OneAttempt,
			})
			_, err := c.GetBytes(t.Context(), "/", nil, 1)
			require.Error(t, err)
			require.EqualValues(t, 1, hits.Load())
		})
	}
}

func TestClient_GetBytesRefusesAnAnswerThatIsTooLarge(t *testing.T) {
	const answer = "0123456789"
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	c := httpx.New(httpx.Config{
		Name: "limit", BaseURL: srv.URL, Rate: rate.Inf,
	})

	body, err := c.GetBytes(t.Context(), "/", nil, int64(len(answer)))
	require.NoError(t, err)
	require.Equal(t, answer, string(body))

	_, err = c.GetBytes(t.Context(), "/file", nil, int64(len(answer)-1))
	require.ErrorIs(t, err, httpx.ErrTooLarge)
	require.ErrorContains(t, err, "/file has more than 9 bytes")
}
