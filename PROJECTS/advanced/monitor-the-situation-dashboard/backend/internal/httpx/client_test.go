/*
©AngelaMos | 2026
client_test.go

Tests for the HTTP client, against local servers that refuse, fail or answer

Where it is about minutes, a provider takes the place of the network, and the
clock is that of synctest.

Tests:
  The rate limit holds up requests that come too fast
  A 5xx is repeated, a 400 is not and says why, and with OneAttempt nothing is
  A 429 is repeated after the time that the server names
  If that is too long, requests fail at once until then or for an hour
  Requests also fail at once while the circuit breaker is open
  A provider that fails or hangs holds up a feed for 90 seconds at most, and no
    answer stays open
  The keys are sent if there are any, and the user agent says where to reach the
    project
  An answer above the limit is refused, also one that never ends

Connects to:
  client.go - the code under test
*/

package httpx_test

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	anySize = 1 << 10
	anyURL  = "https://feed.example"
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
		require.NoError(t, c.GetJSON(ctx, "/", nil, anySize, &out))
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
	require.NoError(t, c.GetJSON(ctx, "/", nil, anySize, &out))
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
				require.ErrorAs(t,
					c.GetJSON(ctx, "/", nil, anySize, &out), &refusal)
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

	ask := func() error {
		var out struct{}
		return c.GetJSON(context.Background(), "/", nil, anySize, &out)
	}
	require.Error(t, ask())
	require.Eventually(t, func() bool { return ask() == nil },
		20*time.Second, 50*time.Millisecond)
	require.EqualValues(t, 2, hits.Load())
}

const (
	unreachable = -1
	hangs       = 0
)

type provider struct {
	status      int
	asked       int
	headers     http.Header
	openAnswers atomic.Int64
}

func (p *provider) RoundTrip(r *http.Request) (*http.Response, error) {
	p.asked++
	p.headers = r.Header
	switch p.status {
	case unreachable:
		return nil, errors.New("connection refused")
	case hangs:
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	p.openAnswers.Add(1)
	return &http.Response{
		StatusCode: p.status,
		Header:     http.Header{},
		Body:       answerOf{strings.NewReader("{}"), p},
		Request:    r,
	}, nil
}

type answerOf struct {
	io.Reader
	provider *provider
}

func (a answerOf) Close() error {
	a.provider.openAnswers.Add(-1)
	return nil
}

func putInPlaceOfTheNetwork(t *testing.T, p *provider) {
	t.Helper()
	network := http.DefaultTransport
	http.DefaultTransport = p
	t.Cleanup(func() { http.DefaultTransport = network })
}

func TestClient_FailsAtOnceWhileTheBreakerIsOpen(t *testing.T) {
	const budget = 2
	p := &provider{status: unreachable}
	putInPlaceOfTheNetwork(t, p)
	synctest.Test(t, func(t *testing.T) {
		c := httpx.New(httpx.Config{
			Name:                     "gone",
			BaseURL:                  anyURL,
			Rate:                     rate.Inf,
			ConsecutiveFailureBudget: budget,
			BreakerTimeout:           time.Hour,
			MaxRetryElapsed:          time.Hour,
		})
		ask := func() error {
			_, err := c.GetBytes(t.Context(), "/", nil, anySize)
			return err
		}
		require.ErrorIs(t, ask(), gobreaker.ErrOpenState)
		time.Sleep(59 * time.Minute)
		require.ErrorIs(t, ask(), gobreaker.ErrOpenState)
		require.Equal(t, budget, p.asked)

		p.status = http.StatusOK
		time.Sleep(2 * time.Minute)
		require.NoError(t, ask())
	})
}

func TestClient_NoProviderHoldsUpAFeedForLong(t *testing.T) {
	for name, tc := range map[string]struct {
		status        int
		atLeast, most time.Duration
	}{
		"answers":           {http.StatusOK, 0, 0},
		"has nothing there": {http.StatusNotFound, 0, 0},
		"refuses":           {http.StatusTooManyRequests, 0, 0},
		"fails":             {http.StatusBadGateway, 45 * time.Second, time.Minute},
		"hangs":             {hangs, time.Minute, 90 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			p := &provider{status: tc.status}
			putInPlaceOfTheNetwork(t, p)
			synctest.Test(t, func(t *testing.T) {
				c := httpx.New(httpx.Config{
					Name: "feed", BaseURL: anyURL, Rate: rate.Inf,
				})
				forADay, cancel := context.WithTimeout(
					t.Context(), 24*time.Hour)
				defer cancel()

				started := time.Now()
				_, err := c.GetBytes(forADay, "/", nil, anySize)
				require.Equal(t, tc.status == http.StatusOK, err == nil, err)
				require.GreaterOrEqual(t, time.Since(started), tc.atLeast)
				require.LessOrEqual(t, time.Since(started), tc.most)
				require.Zero(t, p.openAnswers.Load())
			})
		})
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
	require.NoError(t, c.GetJSON(ctx, "/", nil, anySize, &out))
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
	err := c.GetJSON(ctx, "/", nil, anySize, &out)
	require.ErrorContains(t, err, "client error 400: bad")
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
	require.NoError(t, c.GetJSON(ctx, "/", nil, anySize, &out))
	require.Equal(t, "Bearer bearer-abc", bearer)
	require.Equal(t, "key-xyz", apiKey)
	require.Equal(t, "monitor-test/1.0", ua)
}

func TestClient_SendsNoHeaderForAKeyThatItDoesNotHave(t *testing.T) {
	p := &provider{status: http.StatusOK}
	putInPlaceOfTheNetwork(t, p)
	_, err := httpx.New(httpx.Config{
		Name: "open", BaseURL: anyURL, APIKeyHeader: "Key", Rate: rate.Inf,
	}).GetBytes(t.Context(), "/", nil, anySize)
	require.NoError(t, err)
	require.NotContains(t, p.headers, "Key")
	require.NotContains(t, p.headers, "Authorization")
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
	_, err := c.GetBytes(t.Context(), "/", nil, anySize)
	require.NoError(t, err)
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

func TestClient_RefusesAnAnswerThatIsTooLarge(t *testing.T) {
	const answer = `["12345"]`
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(answer))
		}),
	)
	defer srv.Close()
	c := httpx.New(httpx.Config{
		Name: "limit", BaseURL: srv.URL, Rate: rate.Inf,
	})

	var list []string
	require.NoError(t, c.GetJSON(
		t.Context(), "/list", nil, int64(len(answer)), &list))
	require.Equal(t, []string{"12345"}, list)

	err := c.GetJSON(t.Context(), "/list", nil, int64(len(answer)-1), &list)
	require.ErrorIs(t, err, httpx.ErrTooLarge)
	require.ErrorContains(t, err, "limit/list has more than 8 bytes")
}

func TestClient_StopsReadingAnAnswerThatNeverEnds(t *testing.T) {
	const limit, enoughToFail = 64 << 10, 256 << 20
	sent := make(chan int, 1)
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			numbers := []byte(strings.Repeat("1,", 32<<10))
			total, err := w.Write([]byte("["))
			for n := 0; err == nil && total < enoughToFail; total += n {
				n, err = w.Write(numbers)
			}
			sent <- total
		}),
	)
	defer srv.Close()
	c := httpx.New(httpx.Config{
		Name: "endless", BaseURL: srv.URL, Rate: rate.Inf,
	})

	var list []int
	require.ErrorIs(t,
		c.GetJSON(t.Context(), "/", nil, limit, &list), httpx.ErrTooLarge)
	require.Less(t, <-sent, enoughToFail)
}
