// ©AngelaMos | 2026
// confirm.go

package ioda

import (
	"context"
	"slices"
	"time"
)

// learn/01-CONCEPTS.md explains these numbers with real data.
const (
	minOtherFall = 0.1
	levelSpan    = 12 * time.Hour

	// Sooner or later every signal falls by a tenth. It only says something about
	// an outage if it happens together with the pings.
	sameTime = time.Hour

	// A reading of the searches is about a half hour that can have begun before
	// the outage.
	searchStep = 30 * time.Minute
)

// isConfirmed tells whether people disappeared from Google or routes from the
// Internet when the pings fell. Networks can also just stop answering pings.
//
// Both signals arrive later than the pings. Until then the answer is no, and the
// next poll asks again. It is final once the country was read with everything
// there.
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

// hasFallen tells whether a signal was unusually low at some moment between from
// and until. What is usual follows the time of day, so it is the median at the
// same time on the days before. On a Sunday or a holiday it is less, so the hours
// before from can lower it.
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
