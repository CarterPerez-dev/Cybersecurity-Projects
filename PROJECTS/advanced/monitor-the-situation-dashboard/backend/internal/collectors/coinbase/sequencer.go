/*
©AngelaMos | 2026
sequencer.go

Notices gaps in the sequence numbers of a connection

Observe returns true if a number is not the one after the last. The first
number is never a gap.

Connects to:
  readloop.go - creates one for every connection and observes every frame
*/

package coinbase

type Sequencer struct {
	last int64
	set  bool
}

func NewSequencer() *Sequencer {
	return &Sequencer{}
}

func (s *Sequencer) Observe(seq int64) bool {
	if !s.set {
		s.last = seq
		s.set = true
		return false
	}
	expected := s.last + 1
	s.last = seq
	return seq != expected
}
