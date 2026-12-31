/*
©AngelaMos | 2026
confirm.go

Checks whether an outage also shows in a second signal

Networks can stop answering pings while everybody is online. So the searches on
Google or the routes have to be a tenth lower than usual as well, in the half
hour in which the pings fell or in the hour after the fall. Usual is the median
at the same time of day in the two weeks before, and less on a quiet day. Both
signals arrive later than the pings, so a no can still become a yes at one of
the next polls. learn/01-CONCEPTS.md explains the limits with real data.

Connects to:
  collector.go - readCountry() asks about every outage that is not stored yet
  client.go - FetchReadings() returns the searches and the routes
  signal.go - has Reading, usualSpan and middle()
*/

package ioda

import (
	"context"
	"slices"
	"time"
)

const (
	minOtherFall = 0.1
	levelSpan    = 12 * time.Hour

	sameTime = time.Hour

	searchStep = 30 * time.Minute
)

func (c *Collector) isConfirmed(
	ctx context.Context,
	country string,
	start, now time.Time,
) (bool, error) {
	from, until := start.Truncate(searchStep), start.Add(sameTime)
	if until.Add(maxSignalAge).Before(c.lastRead(country)) {
		return false, nil
	}
	for _, signal := range []Signal{Searches, Routes} {
		readings, err := c.cfg.Fetcher.FetchReadings(
			ctx, signal, country, from.Add(-levelSpan-usualSpan), now)
		if err != nil {
			return false, err
		}
		if hasFallen(readings, from, until) {
			return true, nil
		}
	}
	return false, nil
}

func hasFallen(readings []Reading, from, until time.Time) bool {
	values := make(map[time.Time]float64, len(readings))
	before, level := []float64{}, 1.0
	for _, r := range readings {
		values[r.At] = r.Value
		if r.At.Before(from.Add(-levelSpan)) || r.At.After(until) {
			continue
		}
		usual := usualAt(values, r.At)
		if usual == 0 {
			continue
		}
		share := r.Value / usual
		if r.At.Before(from) {
			before = append(before, share)
			level = min(1, median(before))
			continue
		}
		if share <= (1-minOtherFall)*level {
			return true
		}
	}
	return false
}

func usualAt(values map[time.Time]float64, at time.Time) float64 {
	const day = 24 * time.Hour
	earlier := []float64{}
	for ago := day; ago <= usualSpan; ago += day {
		if value, ok := values[at.Add(-ago)]; ok {
			earlier = append(earlier, value)
		}
	}
	return median(earlier)
}

func median(values []float64) float64 {
	return middle(slices.Sorted(slices.Values(values)))
}
