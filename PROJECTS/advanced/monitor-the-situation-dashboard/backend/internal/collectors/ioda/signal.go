// ©AngelaMos | 2026
// signal.go

package ioda

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
)

// learn/01-CONCEPTS.md explains these numbers with real data.
const (
	minDownPct = 50
	usualSpan  = 14 * 24 * time.Hour

	// An outage is over when most of the networks have been back for backFor. A
	// part of them can stay away for good, so half of them for halfBackFor count
	// as well.
	backShare   = 0.8
	backFor     = time.Hour
	halfBackFor = 24 * time.Hour
)

// Reading is the value of a signal in the time that begins with At.
type Reading struct {
	At    time.Time
	Value float64
}

// findOutages returns what the pings show as outages of a country that began at
// since or later. One that is known to have begun at since is found whatever its
// first reading says, so that it gets an end.
func findOutages(
	country string,
	pings []Reading,
	since time.Time,
	isDown bool,
) []outage.Outage {
	outages := []outage.Outage{}
	var current *fall
	var past history
	for _, r := range pings {
		past.forgetBefore(r.At.Add(-usualSpan))
		usual := past.median()
		if current == nil && usual > 0 && !r.At.Before(since) &&
			(isDown || isHalfGone(r.Value, usual)) {
			current = &fall{start: r.At, usual: usual, lowest: usual}
			if isDown {
				current.start, isDown = since, false
			}
		}
		if current != nil && current.isOver(r) {
			outages = append(outages, current.outage(country))
			current = nil
		}
		past.add(r)
	}
	if current != nil {
		outages = append(outages, current.outage(country))
	}
	return outages
}

func isHalfGone(networks, usual float64) bool {
	return networks <= usual*(100-minDownPct)/100
}

type fall struct {
	start, end     time.Time
	usual, lowest  float64
	back, halfBack spell
}

func (f *fall) isOver(r Reading) bool {
	f.lowest = min(f.lowest, r.Value)
	back := f.back.lasts(r.At, r.Value >= backShare*f.usual)
	halfBack := f.halfBack.lasts(r.At, !isHalfGone(r.Value, f.usual))
	switch {
	case back >= backFor:
		f.end = f.back.since
	case halfBack >= halfBackFor:
		f.end = f.halfBack.since
	}
	return !f.end.IsZero()
}

func (f *fall) outage(country string) outage.Outage {
	o := outage.Outage{
		ID:              fmt.Sprintf("ioda-%s-%d", country, f.start.Unix()),
		StartDate:       f.start,
		Locations:       []string{country},
		ASNs:            []int64{},
		NetworksDownPct: int(math.Round(100 * (1 - f.lowest/f.usual))),
	}
	if !f.end.IsZero() {
		o.EndDate = &f.end
	}
	return o
}

type spell struct {
	since time.Time
}

func (s *spell) lasts(at time.Time, isTrue bool) time.Duration {
	if !isTrue {
		s.since = time.Time{}
		return 0
	}
	if s.since.IsZero() {
		s.since = at
	}
	return at.Sub(s.since)
}

type history struct {
	readings []Reading
	sorted   []float64
}

func (h *history) add(r Reading) {
	i, _ := slices.BinarySearch(h.sorted, r.Value)
	h.sorted = slices.Insert(h.sorted, i, r.Value)
	h.readings = append(h.readings, r)
}

func (h *history) forgetBefore(oldest time.Time) {
	for len(h.readings) > 0 && h.readings[0].At.Before(oldest) {
		i, _ := slices.BinarySearch(h.sorted, h.readings[0].Value)
		h.sorted = slices.Delete(h.sorted, i, i+1)
		h.readings = h.readings[1:]
	}
}

func (h *history) median() float64 { return middle(h.sorted) }

func middle(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[len(sorted)/2]
}
