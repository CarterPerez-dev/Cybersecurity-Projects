/*
©AngelaMos | 2026
signal.go

Finds the outages of a country in its pings

An outage begins when at least half of the usual networks are gone. It is over
when 80% of them have answered for an hour, or more than half for a whole day.
Usual is the median of the two weeks before. learn/01-CONCEPTS.md explains the
limits with twelve weeks of real data.

Key exports:
  Reading - The value of a signal in the time that begins with At

Connects to:
  collector.go - calls findOutages() for every country that it reads
  client.go - FetchReadings() returns the pings
  confirm.go - uses usualSpan and middle() for the other signals
  outage.go - Outage is the result
*/

package ioda

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
)

const (
	minDownPct = 50
	usualSpan  = 14 * 24 * time.Hour

	backShare   = 0.8
	backFor     = time.Hour
	halfBackFor = 24 * time.Hour
)

type Reading struct {
	At    time.Time
	Value float64
}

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
