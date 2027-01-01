/*
©AngelaMos | 2026
dispatcher.go

Loop that hands the events of the bus to the alert engine

Dispatcher passes on one event after the other, until the bus closes the
channel. Until the rules have been loaded for the first time, the events wait in
that channel, because after a start the feeds report what has happened in the
meantime. The rules and deliveries that are still running at the end have ten
seconds to finish. After that they are cancelled, with a line in the log. The
history still gets every alert that did not go out, also those that were waiting
for their turn. A cancelled context does not end the loop, or the last alerts
would be lost.

Connects to:
  bus.go - Subscribe() returns the channel, and Run() closes it at the end
  engine.go - RefreshLoop() loads the rules, Evaluate() gets each event, and
    Wait() ends when nothing is left to do
  stages.go - creates the dispatcher, and waits for it when the backend stops
*/

package alerts

import (
	"context"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const finishTimeout = 10 * time.Second

type Dispatcher struct {
	in     <-chan events.Event
	engine *Engine
}

func NewDispatcher(in <-chan events.Event, engine *Engine) *Dispatcher {
	return &Dispatcher{in: in, engine: engine}
}

func (d *Dispatcher) Run(ctx context.Context) error {
	ctx, abandon := context.WithCancel(context.WithoutCancel(ctx))
	defer abandon()
	<-d.engine.loaded
	for ev := range d.in {
		d.engine.Evaluate(ctx, ev)
	}
	defer time.AfterFunc(finishTimeout, func() {
		d.engine.logger.Warn("alerts: gave up what was still unfinished",
			"after", finishTimeout)
		abandon()
	}).Stop()
	d.engine.Wait()
	return nil
}
