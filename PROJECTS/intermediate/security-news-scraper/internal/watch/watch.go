/*
©AngelaMos | 2026
watch.go

The loop of the watch daemon, which runs one cycle for every tick

It knows nothing about feeds or the store. The cycle, the ticker, and the
notifier come in through Options, so a test needs no clock and no network. A
cycle that fails is logged, and the loop goes on. Report.Err is returned last,
because waiting alerts should go out even if every feed failed.

Key exports:
  Run, Once - The loop until the context ends, and a single cycle for cron
  Options, Ticker - What the loop needs, and the clock that a test replaces

Connects to:
  watch.go (cmd) - calls Run or Once with the real cycle
  notify.go, report.go - have the Notifier and the Report
*/

package watch

import (
	"context"
	"fmt"
	"io"
	"time"
)

type Ticker interface {
	C() <-chan time.Time
	Stop()
}

type realTicker struct{ t *time.Ticker }

func (r realTicker) C() <-chan time.Time { return r.t.C }
func (r realTicker) Stop()               { r.t.Stop() }

func NewRealTicker(d time.Duration) Ticker { return realTicker{t: time.NewTicker(d)} }

type Options struct {
	Interval   time.Duration
	RunAtStart bool
	Cycle      func(context.Context) (Report, error)
	Notifier   Notifier
	NewTicker  func(time.Duration) Ticker
	Out        io.Writer
}

func (o Options) validate() error {
	if o.Cycle == nil {
		return fmt.Errorf("watch: Cycle is required")
	}
	if o.Interval <= 0 {
		return fmt.Errorf("watch: Interval must be > 0, got %v", o.Interval)
	}
	return nil
}

func Run(ctx context.Context, opts Options) error {
	if err := opts.validate(); err != nil {
		return err
	}
	out := resolveOut(opts.Out)
	newTicker := opts.NewTicker
	if newTicker == nil {
		newTicker = NewRealTicker
	}

	fmt.Fprintf(out, "watch: starting, interval %s\n", opts.Interval)

	if opts.RunAtStart {
		if stop, err := cycleAndNotify(ctx, opts, out); stop {
			return shutdown(out)
		} else if err != nil {
			fmt.Fprintf(out, "watch: cycle error: %v\n", err)
		}
	}

	ticker := newTicker(opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return shutdown(out)
		case <-ticker.C():
			if stop, err := cycleAndNotify(ctx, opts, out); stop {
				return shutdown(out)
			} else if err != nil {
				fmt.Fprintf(out, "watch: cycle error: %v\n", err)
			}
		}
	}
}

func Once(ctx context.Context, opts Options) error {
	if err := opts.validate(); err != nil {
		return err
	}
	out := resolveOut(opts.Out)
	_, err := cycleAndNotify(ctx, opts, out)
	return err
}

func cycleAndNotify(ctx context.Context, opts Options, out io.Writer) (stop bool, err error) {
	if ctx.Err() != nil {
		return true, nil
	}
	report, err := opts.Cycle(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return true, nil
		}
		return false, err
	}
	logReport(out, report)
	if opts.Notifier == nil || len(report.Notable) == 0 {
		return false, report.Err
	}
	if err := opts.Notifier.Notify(ctx, report); err != nil {
		if ctx.Err() != nil {
			return true, nil
		}
		return false, err
	}
	fmt.Fprintf(out, "watch: notified %d notable\n", len(report.Notable))
	return false, report.Err
}

func shutdown(out io.Writer) error {
	fmt.Fprintln(out, "watch: shutdown")
	return nil
}

func resolveOut(out io.Writer) io.Writer {
	if out != nil {
		return out
	}
	return io.Discard
}

func logReport(out io.Writer, r Report) {
	fmt.Fprintf(out, "watch: cycle done in %s: %d new, %d dup, %d clusters, %d enriched (%d KEV), %d failed, %d notable\n",
		r.Duration.Round(time.Millisecond), r.NewArticles, r.Duplicates, r.Clusters, r.Enriched, r.KEVHits, r.Failed, len(r.Notable))
	if r.SkippedItems > 0 {
		fmt.Fprintf(out, "watch: skipped %d %s without a usable link\n", r.SkippedItems, plural(r.SkippedItems, "item", "items"))
	}
	if r.WaitingAlerts > 0 {
		fmt.Fprintf(out, "watch: %d more notable %s for the next cycle\n", r.WaitingAlerts, plural(r.WaitingAlerts, "story waits", "stories wait"))
	}
	if r.ExpiredAlerts > 0 {
		fmt.Fprintf(out, "watch: %d waiting %s older than cluster.lookback_hours\n", r.ExpiredAlerts,
			plural(r.ExpiredAlerts, "alert expired, its story is", "alerts expired, their stories are"))
	}
}
