/*
©AngelaMos | 2026
spool.go

Keeps what Postgres cannot take at the moment, and stores it as soon as it can

Everything that belongs to a hit is written through a Spool, because a hit that
came during an outage does not come again. A write that fails is repeated every
second until it works or is refused. Postgres can have done it although its
answer never came, so doing a write twice must be the same as doing it once.

The writes of a visit stay in order. One with InTurn builds on an earlier one,
as the outcome of an alert does on its event, and waits for it. All others are
tried at once, or a flood of hits would line up behind the first one and never
end. After a failure the next visit has its turn, because only the row of this
one may be locked.

The writes wait in memory, 512 at most. If one more comes, the token or the
network that has taken the most places loses its newest one, and first where both
come together. So a flood pays for itself, whether it repeats one token or tries
one ID after the other, and what came before it stays. The log has everything
that was dropped or was left at the end.

Key exports:
  Spool, NewSpool - The writes that wait
  Write - One of them, with the visit it belongs to and a name for the log
  Spool.Write, Spool.Keep - Try it first, or let it wait from the beginning
  Spool.Settle - Waits until nothing is left
  Spool.Shutdown - Does the same, and stops then

Connects to:
  database.go - CanWorkLater() tells an outage from a refusal
  clientip.go - Network() counts a whole IPv6 /64 as one visitor
  service.go (event) - stores the hits through it
  main.go (canary) - stores fingerprints and the outcomes of alerts through it
*/

package core

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
)

const (
	spoolCapacity = 512
	spoolTimeout  = 5 * time.Second
	spoolPause    = time.Second
)

type Write struct {
	TokenID  string
	SourceIP string
	What     string
	InTurn   bool
	Do       func(ctx context.Context) error

	number  uint64
	network string
}

func (w Write) isOfSameVisitAs(other Write) bool {
	return w.TokenID == other.TokenID && w.SourceIP == other.SourceIP
}

func (w Write) logged() slog.Attr {
	return slog.GroupAttrs(
		"",
		slog.String("what", w.What),
		slog.String("token_id", w.TokenID),
		slog.String("source_ip", w.SourceIP),
	)
}

type Spool struct {
	logger  *slog.Logger
	running context.Context
	stop    context.CancelFunc
	mu      sync.Mutex
	waiting []Write
	kept    uint64
	idle    chan struct{}
}

func NewSpool(logger *slog.Logger) *Spool {
	s := &Spool{logger: logger, idle: make(chan struct{})}
	s.running, s.stop = context.WithCancel(context.Background())
	close(s.idle)
	return s
}

func (s *Spool) Write(ctx context.Context, w Write) error {
	if w.InTurn && s.hasOthersOfVisit(w) {
		s.Keep(w)
		return nil
	}
	err := w.Do(ctx)
	if !CanWorkLater(err) {
		return err
	}
	s.logger.WarnContext(ctx, "not stored yet, trying again until it is",
		w.logged(), "error", err)
	s.Keep(w)
	return nil
}

func (s *Spool) hasOthersOfVisit(w Write) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.waiting, w.isOfSameVisitAs)
}

func (s *Spool) Keep(w Write) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running.Err() != nil {
		s.logLoss(w)
		return
	}
	s.kept++
	w.number, w.network = s.kept, clientip.Network(w.SourceIP)
	s.waiting = append(s.waiting, w)
	if len(s.waiting) == 1 {
		s.idle = make(chan struct{})
		go s.work(s.idle)
	}
	if len(s.waiting) > spoolCapacity {
		s.logLoss(s.dropFromTheBusiest())
	}
}

func (s *Spool) dropFromTheBusiest() Write {
	forToken, fromNetwork := map[string]int{}, map[string]int{}
	forBoth := map[[2]string]int{}
	both := func(w Write) [2]string { return [2]string{w.TokenID, w.network} }
	for _, w := range s.waiting {
		forToken[w.TokenID]++
		fromNetwork[w.network]++
		forBoth[both(w)]++
	}
	taken := func(w Write) int {
		return max(forToken[w.TokenID], fromNetwork[w.network])
	}
	notUnderWay := s.waiting[1:]
	dropped := slices.MaxFunc(notUnderWay, func(a, b Write) int {
		return cmp.Or(
			cmp.Compare(taken(a), taken(b)),
			cmp.Compare(forBoth[both(a)], forBoth[both(b)]),
			cmp.Compare(a.number, b.number),
		)
	})
	s.waiting = slices.DeleteFunc(s.waiting, func(w Write) bool {
		return w.number == dropped.number
	})
	return dropped
}

func (s *Spool) logLoss(w Write) {
	s.logger.Error("lost, nothing but this line is left of it", w.logged())
}

func (s *Spool) work(idle chan<- struct{}) {
	defer close(idle)
	for s.running.Err() == nil {
		next := s.first()
		ctx, cancel := context.WithTimeout(s.running, spoolTimeout)
		err := next.Do(ctx)
		cancel()
		if CanWorkLater(err) {
			s.letOthersGoFirst(next)
			select {
			case <-s.running.Done():
			case <-time.After(spoolPause):
			}
			continue
		}
		if err != nil {
			s.logger.Warn("not stored, and trying again would not help",
				next.logged(), "error", err)
		}
		if s.removeFirst() == 0 {
			return
		}
	}
}

func (s *Spool) first() Write {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waiting[0]
}

func (s *Spool) removeFirst() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting = s.waiting[1:]
	return len(s.waiting)
}

func (s *Spool) letOthersGoFirst(failed Write) {
	rank := func(w Write) int {
		if w.isOfSameVisitAs(failed) {
			return 1
		}
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	slices.SortStableFunc(s.waiting, func(a, b Write) int {
		return cmp.Compare(rank(a), rank(b))
	})
}

func (s *Spool) Settle(ctx context.Context) {
	select {
	case <-s.whenIdle():
	case <-ctx.Done():
	}
}

func (s *Spool) Shutdown(ctx context.Context) {
	s.Settle(ctx)
	s.stop()
	<-s.whenIdle()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.waiting {
		s.logLoss(w)
	}
}

func (s *Spool) whenIdle() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.idle
}
