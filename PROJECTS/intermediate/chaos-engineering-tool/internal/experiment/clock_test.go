/*
©AngelaMos | 2026
clock_test.go

A clock for the engine that skips every wait, so that test runs are short

skipClock moves its time ahead instead of waiting. The time that a probe really
takes counts as well, but it is far below the pause between two rounds, so a run
gets all the samples that its timing asks for. A stand-in target that measures
time, for a cache or for its start, has to read this clock too. By the real one,
hardly any time passes during a run.

Connects to:
  engine.go - has Now and Wait, which engine() replaces
  idleness_test.go, revocation_test.go - have targets with a cache
  lifetime_test.go, replacement_test.go - have a DNS cache and a slow start
*/

package experiment

import (
	"context"
	"sync/atomic"
	"time"
)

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
