/*
©AngelaMos | 2026
ratelimit_internal_test.go

Tests for the cleanup of the limits that are counted in memory

They are in the package middleware itself, because they look at the entries.

Tests:
  An address is forgotten when its last request is more than ten minutes ago, also
    one that comes after all others are forgotten
  The cleanup can run while requests are being counted

Connects to:
  ratelimit.go - the code under test
*/

package middleware

import (
	"maps"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLocalLimiter_ForgetsAnAddressThatHasBeenIdleForLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, limit := newLocalLimiter(), PerWindow(1, 1, time.Hour)
		known := func() []string {
			synctest.Wait()
			l.mu.Lock()
			defer l.mu.Unlock()
			return slices.Sorted(maps.Keys(l.entries))
		}
		for range 2 {
			l.allow("idle", limit)
			time.Sleep(5 * time.Minute)
			l.allow("busy", limit)
			time.Sleep(5 * time.Minute)
			require.Equal(t, []string{"busy", "idle"}, known())
			time.Sleep(5 * time.Minute)
			require.Equal(t, []string{"busy"}, known())
			time.Sleep(5 * time.Minute)
			require.Empty(t, known())
		}
	})
}

func TestLocalLimiter_CleansUpWhileRequestsAreCounted(t *testing.T) {
	const visitors, rounds = 8, 100
	l := newLocalLimiter()
	var requests sync.WaitGroup
	for i := range visitors {
		requests.Go(func() {
			for range rounds {
				l.allow(strconv.Itoa(i), PerWindow(1, 1, time.Hour))
			}
		})
	}
	for range rounds {
		l.forgetIdle()
	}
	requests.Wait()
	require.Len(t, l.entries, visitors)
}
