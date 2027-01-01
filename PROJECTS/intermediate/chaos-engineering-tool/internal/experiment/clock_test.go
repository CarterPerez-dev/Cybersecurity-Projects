// ©AngelaMos | 2026
// clock_test.go

package experiment

import (
	"context"
	"sync/atomic"
	"time"
)

// skipClock is the machine's clock with the waiting left out. The time a probe
// takes still counts, and it is far below the period between two pairs, so a run
// collects the samples its timing asks for on a slow machine as on a fast one.
// Whatever a target under test measures time for has to read the same clock.
type skipClock struct {
	skipped atomic.Int64
}

func (c *skipClock) now() time.Time {
	return time.Now().UTC().Add(time.Duration(c.skipped.Load()))
}

func (c *skipClock) wait(_ context.Context, duration time.Duration) {
	c.skipped.Add(int64(duration))
}

func (c *skipClock) engine(injector Injector) Engine {
	return Engine{Injector: injector, Now: c.now, Wait: c.wait}
}
