/*
©AngelaMos | 2026
limiter_test.go

Tests for the rate limit and the circuit breaker

Tests:
  After a burst of four calls, each one waits until the rate allows it
  After three failures in a row the breaker is open, and nothing is called
  Without other settings it takes five, and half a minute until it closes
  An open breaker answers at once, even if the rate allows no call for an hour

Connects to:
  limiter.go - the code under test
*/

package ratelimit_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
)

func TestLimiter_SpreadsTheCallsAfterABurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lim := ratelimit.New[string](ratelimit.Config{
			Name: "test-rate", Rate: rate.Every(time.Minute), Burst: 4,
		})
		started := time.Now()
		for _, minutes := range []int{0, 0, 0, 0, 1, 2, 3} {
			_, err := lim.Do(t.Context(),
				func(context.Context) (string, error) {
					require.WithinDuration(t,
						started.Add(time.Duration(minutes)*time.Minute),
						time.Now(), time.Second)
					return "ok", nil
				})
			require.NoError(t, err)
		}
	})
}

func TestLimiter_OpensBreakerOnRepeatedFailures(t *testing.T) {
	lim := ratelimit.New[string](ratelimit.Config{
		Name:                     "test-fail",
		Rate:                     rate.Every(2 * time.Millisecond),
		Burst:                    10,
		ConsecutiveFailureBudget: 3,
		BreakerTimeout:           50 * time.Millisecond,
	})

	ctx := context.Background()
	failure := errors.New("upstream broken")

	for i := 0; i < 3; i++ {
		_, _ = lim.Do(
			ctx,
			func(_ context.Context) (string, error) { return "", failure },
		)
	}

	called := false
	_, err := lim.Do(ctx, func(_ context.Context) (string, error) {
		called = true
		return "", nil
	})
	require.False(
		t,
		called,
		"should not have called function — breaker should be open",
	)
	require.ErrorIs(t, err, gobreaker.ErrOpenState)
}

func TestLimiter_FiveFailuresInARowStopTheCallsForHalfAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lim := ratelimit.New[string](
			ratelimit.Config{Name: "test-defaults", Rate: rate.Inf})
		broken := errors.New("upstream broken")
		requireCalls := func(times int, answer, want error) {
			t.Helper()
			for range times {
				_, err := lim.Do(t.Context(),
					func(context.Context) (string, error) {
						return "", answer
					})
				require.ErrorIs(t, err, want)
			}
		}

		requireCalls(4, broken, broken)
		requireCalls(1, nil, nil)
		requireCalls(5, broken, broken)
		requireCalls(1, nil, gobreaker.ErrOpenState)
		time.Sleep(29 * time.Second)
		requireCalls(1, nil, gobreaker.ErrOpenState)
		time.Sleep(2 * time.Second)
		requireCalls(2, nil, nil)
	})
}

func TestLimiter_AnOpenBreakerAnswersBeforeTheRateAllowsACall(t *testing.T) {
	lim := ratelimit.New[string](ratelimit.Config{
		Name:                     "test-open",
		Rate:                     rate.Every(time.Hour),
		Burst:                    1,
		ConsecutiveFailureBudget: 1,
		BreakerTimeout:           time.Hour,
	})
	failure := errors.New("upstream broken")
	fail := func(context.Context) (string, error) { return "", failure }
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	_, err := lim.Do(ctx, fail)
	require.ErrorIs(t, err, failure)
	_, err = lim.Do(ctx, fail)
	require.ErrorIs(t, err, gobreaker.ErrOpenState)
}
