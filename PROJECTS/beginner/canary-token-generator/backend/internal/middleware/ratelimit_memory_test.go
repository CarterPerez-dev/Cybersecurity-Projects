/*
©AngelaMos | 2026
ratelimit_memory_test.go

Test that the counters in memory do not pile up

It is in the package itself, because nobody outside can tell a client that was
forgotten from one with its whole budget.

Tests:
  A client is forgotten once its whole budget is back, and not before

Connects to:
  ratelimit.go - the code under test
*/

package middleware

import (
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLocalLimiter_ForgetsAClientOnceItsBudgetIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const perRequest = 30 * time.Minute
		limiter := newLocalLimiter(PerHour(2, 2))
		clients := func() []string {
			limiter.mu.Lock()
			defer limiter.mu.Unlock()
			return slices.Sorted(maps.Keys(limiter.budgets))
		}
		limiter.allow("came once")
		limiter.allow("came twice")
		limiter.allow("came twice")

		time.Sleep(perRequest - time.Second)
		require.Equal(t, []string{"came once", "came twice"}, clients())

		time.Sleep(forgetInterval + time.Second)
		require.Equal(t, []string{"came twice"}, clients())

		time.Sleep(perRequest)
		require.Empty(t, clients())
	})
}
