/*
©AngelaMos | 2026
sample.go

Collects the outcomes of a window and counts what the verdict needs

Many counts depend on the order. An acceptance after a refusal is a bypass, for
example, while one before it may come from a cache that is about to run out, and
an outcome that is neither of the two changes nothing there. closed lists what
counts as a refusal. Without it that is Rejected alone, except in ClosedAfter(),
which then counts nothing. AcceptedFor() is a lower bound, because khaos only
knows the moments in which it asked.

Key exports:
  Stream, Window - The outcomes of one credential, and a stream for each of them
  AcceptedAfter, AcceptedDespiteLapse, ClosedAfter - Counts that need the order
  Undecided, Unsettled, Gaps - Where khaos did not see what was decided

Connects to:
  probe.go - has Outcome and Disposition
  engine.go - puts every outcome into its window with Record()
  verdict.go, record.go - judge with these counts, and put some into run.json
*/

package probe

import (
	"slices"
	"time"
)

type Stream struct {
	Credential Credential `json:"credential"`
	Outcomes   []Outcome  `json:"outcomes"`
}

func (s Stream) Count(d Disposition) int {
	n := 0
	for _, outcome := range s.Outcomes {
		if outcome.Disposition == d {
			n++
		}
	}
	return n
}

func (s Stream) Len() int {
	return len(s.Outcomes)
}

func (s Stream) Countable() int {
	n := 0
	for _, outcome := range s.Outcomes {
		if outcome.Disposition.Countable() {
			n++
		}
	}
	return n
}

func (s Stream) Any(d Disposition) bool {
	return s.Count(d) > 0
}

func (s Stream) Answered() int {
	n := 0
	for _, outcome := range s.Outcomes {
		if outcome.Disposition.Answered() {
			n++
		}
	}
	return n
}

func (s Stream) Responded() bool {
	return slices.ContainsFunc(s.Outcomes, func(outcome Outcome) bool {
		return outcome.Disposition.Responded()
	})
}

func (s Stream) Silence() Stream {
	rest, _ := s.only(Disposition.Countable).after(Disposition.Responded)

	return rest
}

func (s Stream) Unserved() Stream {
	rest, _ := s.only(Disposition.Countable).after(
		func(d Disposition) bool { return d == Accepted },
	)

	return rest
}

func (s Stream) Undecided(
	closed ...Disposition,
) (rest Stream, longestBefore int) {
	return s.after(func(d Disposition) bool {
		return d == Accepted || shut(d, closed)
	})
}

func (s Stream) Unsettled() Stream {
	return s.only(Disposition.LeavesOpen)
}

func (s Stream) IsStray() bool {
	return s.Len() == 1 && s.Responded()
}

func (s Stream) only(kept func(Disposition) bool) Stream {
	out := Stream{Credential: s.Credential}

	for _, outcome := range s.Outcomes {
		if kept(outcome.Disposition) {
			out.Outcomes = append(out.Outcomes, outcome)
		}
	}

	return out
}

func (s Stream) after(
	last func(Disposition) bool,
) (rest Stream, longestBefore int) {
	rest.Credential = s.Credential

	for _, outcome := range s.Outcomes {
		if !last(outcome.Disposition) {
			rest.Outcomes = append(rest.Outcomes, outcome)
			continue
		}

		longestBefore = max(longestBefore, rest.Countable())
		rest.Outcomes = nil
	}

	return rest, longestBefore
}

type Gap struct {
	Refused   int
	Undecided int
}

func (g Gap) Covers(other Gap) bool {
	return g.Refused >= other.Refused && g.Undecided >= other.Undecided
}

func (s Stream) Gaps(closed ...Disposition) (before []Gap, now Gap) {
	neverSent := 0

	for _, outcome := range s.Outcomes {
		switch {
		case shut(outcome.Disposition, closed):
			now.Refused++
		case !outcome.Disposition.Countable():
			neverSent++
		case outcome.Disposition != Accepted:
			now.Undecided++
		default:
			if now != (Gap{}) {
				before = append(before, now)
			}
			now, neverSent = Gap{}, 0
		}
	}

	now.Undecided += neverSent
	if rest, _ := s.Undecided(closed...); rest.IsStray() {
		now.Undecided--
	}

	return before, now
}

func (s Stream) Distribution() map[Disposition]int {
	out := make(map[Disposition]int, len(s.Outcomes))
	for _, outcome := range s.Outcomes {
		out[outcome.Disposition]++
	}
	return out
}

func (s Stream) AcceptedAfter(rejected bool, closed ...Disposition) int {
	count := 0

	for _, outcome := range s.Outcomes {
		switch {
		case shut(outcome.Disposition, closed):
			rejected = true
		case outcome.Disposition == Accepted:
			if rejected {
				count++
			}
		default:
		}
	}

	return count
}

func shut(disposition Disposition, closed []Disposition) bool {
	if len(closed) == 0 {
		return disposition == Rejected
	}

	return slices.Contains(closed, disposition)
}

func (s Stream) AnyClosed(closed ...Disposition) bool {
	for _, outcome := range s.Outcomes {
		if shut(outcome.Disposition, closed) {
			return true
		}
	}

	return false
}

func (s Stream) AcceptedAfterRejected() int {
	return s.AcceptedAfter(false)
}

func (s Stream) AcceptedFor(
	rejected bool,
	closed ...Disposition,
) time.Duration {
	var (
		total       time.Duration
		first, last time.Time
	)

	for _, outcome := range s.Outcomes {
		switch {
		case shut(outcome.Disposition, closed):
			total += last.Sub(first)
			first, last = time.Time{}, time.Time{}
			rejected = true
		case outcome.Disposition == Accepted && rejected:
			if first.IsZero() {
				first = outcome.At
			}
			last = outcome.At
		default:
		}
	}

	return total + last.Sub(first)
}

func (s Stream) AcceptedDespiteLapse(closed ...Disposition) int {
	if !s.AnyClosed(closed...) {
		return s.Count(Accepted)
	}

	return s.AcceptedAfter(false, closed...)
}

func (s Stream) RejectedAfter(accepted bool) int {
	return s.ClosedAfter(accepted, Rejected)
}

func (s Stream) ClosedAfter(accepted bool, closed ...Disposition) int {
	count := 0

	for _, outcome := range s.Outcomes {
		switch {
		case outcome.Disposition == Accepted:
			accepted = true
		case slices.Contains(closed, outcome.Disposition):
			if accepted {
				count++
			}
		default:
		}
	}

	return count
}

type Window struct {
	Valid   Stream `json:"valid"`
	Invalid Stream `json:"invalid"`
	Revoked Stream `json:"revoked,omitempty"`
	Forged  Stream `json:"forged,omitempty"`
}

func (w Window) Paired() int {
	return min(w.Valid.Countable(), w.Invalid.Countable())
}

func (w Window) Len() int {
	return w.Paired()
}

func (w Window) Streams() []Stream {
	return []Stream{w.Valid, w.Invalid, w.Revoked, w.Forged}
}

func (w Window) Credentials() int {
	n := 0
	for _, stream := range w.Streams() {
		if stream.Len() > 0 {
			n++
		}
	}

	return n
}

func (w Window) Requests() int {
	n := 0
	for _, stream := range w.Streams() {
		n += stream.Countable()
	}

	return n
}

func (w *Window) Record(outcome Outcome) {
	switch outcome.Credential {
	case Invalid:
		w.Invalid.Credential = Invalid
		w.Invalid.Outcomes = append(w.Invalid.Outcomes, outcome)
	case Revoked:
		w.Revoked.Credential = Revoked
		w.Revoked.Outcomes = append(w.Revoked.Outcomes, outcome)
	case Forged:
		w.Forged.Credential = Forged
		w.Forged.Outcomes = append(w.Forged.Outcomes, outcome)
	default:
		w.Valid.Credential = Valid
		w.Valid.Outcomes = append(w.Valid.Outcomes, outcome)
	}
}
