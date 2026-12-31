/*
©AngelaMos | 2026
sequencer.go

Notices gaps in the sequence numbers of a connection

Observe returns true if a number is not the one after the last. The first
number is never a gap, and neither is the first one after Reset.

Connects to:
  readloop.go - observes tickers and heartbeats, and resets it at a snapshot
  collector.go - creates one for every connection
*/

package coinbase

import "sync"

type Sequencer struct {
	mu   sync.Mutex
	last int64
	set  bool
}

func NewSequencer() *Sequencer {
	return &Sequencer{}
}

func (s *Sequencer) Observe(seq int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.set {
		s.last = seq
		s.set = true
		return false
	}
	expected := s.last + 1
	s.last = seq
	return seq != expected
}

func (s *Sequencer) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set = false
	s.last = 0
}
