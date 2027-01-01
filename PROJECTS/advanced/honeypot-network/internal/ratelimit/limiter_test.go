/*
©AngelaMos | 2026
limiter_test.go

Tests for the token buckets that limit each address

The tests of Allow get one new token an hour, so only the burst counts.
Those of Wait use the clock of synctest, where seconds pass at once.

Tests:
  Allow lets the burst through and refuses the next call
  Every address has a bucket of its own
  Count knows every address, also when fifty arrive at once and after Stop
  Wait slows an address down to its rate, and the others do not wait
  A call for more tokens than the burst costs only the burst
  A cancelled Wait uses up what is left before it fails

Connects to:
  limiter.go - the code under test
*/

package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestAllowWithinBurst(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 3)
	defer l.Stop()

	assert.True(t, l.Allow("10.0.0.1"))
	assert.True(t, l.Allow("10.0.0.1"))
	assert.True(t, l.Allow("10.0.0.1"))
}

func TestAllowExceedsBurst(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 2)
	defer l.Stop()

	assert.True(t, l.Allow("10.0.0.1"))
	assert.True(t, l.Allow("10.0.0.1"))
	assert.False(t, l.Allow("10.0.0.1"))
}

func TestDifferentIPsIndependent(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 1)
	defer l.Stop()

	assert.True(t, l.Allow("10.0.0.1"))
	assert.False(t, l.Allow("10.0.0.1"))

	assert.True(t, l.Allow("10.0.0.2"))
}

func TestCountTracksUniqueIPs(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 5)
	defer l.Stop()

	l.Allow("10.0.0.1")
	l.Allow("10.0.0.2")
	l.Allow("10.0.0.3")
	assert.Equal(t, 3, l.Count())

	l.Allow("10.0.0.1")
	assert.Equal(t, 3, l.Count())
}

func TestAllowConcurrent(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 100)
	defer l.Stop()

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := fmt.Sprintf("10.0.%d.%d", idx/256, idx%256)
			l.Allow(ip)
		}(i)
	}
	wg.Wait()

	assert.Equal(t, 50, l.Count())
}

func TestWaitSlowsOneAddressDownToItsRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewIPLimiter(10, 20)
		defer l.Stop()

		start := time.Now()
		for range 20 {
			require.NoError(t, l.Wait(t.Context(), "10.0.0.1", 1))
		}
		assert.Zero(t, time.Since(start), "the burst is free")

		for range 30 {
			require.NoError(t, l.Wait(t.Context(), "10.0.0.1", 1))
		}
		assert.InDelta(t, 3, time.Since(start).Seconds(), 0.01)

		start = time.Now()
		require.NoError(t, l.Wait(t.Context(), "10.0.0.2", 20))
		assert.Zero(t, time.Since(start), "others do not wait")
	})
}

func TestWaitAcceptsMoreThanTheBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewIPLimiter(10, 20)
		defer l.Stop()

		start := time.Now()
		for range 3 {
			require.NoError(t, l.Wait(t.Context(), "10.0.0.1", 1000))
		}
		assert.InDelta(t, 4, time.Since(start).Seconds(), 0.01)
	})
}

func TestCancelledWaitStillUsesWhatIsLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewIPLimiter(10, 3)
		defer l.Stop()
		gone, cancel := context.WithCancel(t.Context())
		cancel()

		for range 3 {
			require.NoError(t, l.Wait(gone, "10.0.0.1", 1))
		}
		require.ErrorIs(t,
			l.Wait(gone, "10.0.0.1", 1), context.Canceled,
		)
	})
}

func TestStopLifecycle(t *testing.T) {
	l := NewIPLimiter(rate.Every(time.Hour), 5)
	l.Allow("10.0.0.1")
	l.Stop()

	assert.Equal(t, 1, l.Count())
}
