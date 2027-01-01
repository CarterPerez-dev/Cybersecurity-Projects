/*
©AngelaMos | 2026
dispatcher.go

Loop that hands the events of the bus to the alert engine

Dispatcher passes on one event after the other. It ends when its context is
cancelled or the bus closes the channel, and then waits for the rules and
deliveries that are still running.

Connects to:
  bus.go - Subscribe() returns the channel it reads
  engine.go - calls Evaluate() for each event and Wait() at the end
  main.go - creates the dispatcher and runs it beside the collectors
*/

package alerts

import (
	"context"
	"log/slog"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type Dispatcher struct {
	in     <-chan events.Event
	engine *Engine
	logger *slog.Logger
}

func NewDispatcher(
	in <-chan events.Event,
	engine *Engine,
	logger *slog.Logger,
) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{in: in, engine: engine, logger: logger}
}

func (d *Dispatcher) Run(ctx context.Context) error {
	defer d.engine.Wait()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-d.in:
			if !ok {
				return nil
			}
			d.engine.Evaluate(ctx, ev)
		}
	}
}
