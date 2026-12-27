// ©AngelaMos | 2026
// baseline.go

package gdelt

import (
	"math"
	"slices"
	"time"
)

const (
	baselineFiles    = 24 * 4
	minBaselineShare = 0.9

	// A rare theme has hours without an article. Next to them, a single one
	// must not look like a spike.
	minStdDev = 1.0
)

// Count is the number of articles in a file, and of those about each theme. It
// is empty for a file that is missing or broken.
type Count struct {
	Articles int
	Themes   map[string]int
}

// Counts has the count of each file for the time in its name.
type Counts map[time.Time]Count

// ZScore tells how unusual the attention for a theme is next to the day before,
// in standard deviations.
//
// It is the lower score of two, one for the number of articles and one for their
// share of all articles. On a Monday morning more is published about almost every
// theme than on Sunday, and at the weekend a war has a larger share of the news
// only because there is less of the rest.
//
// News also follows the time of day, so next to a baseline of one night every
// morning is a spike. The score stays 0 until the baseline covers almost the
// whole day.
func (c Counts) ZScore(file time.Time, theme string) float64 {
	day := c.dayBefore(file, theme)
	if len(day) == 0 {
		return 0
	}
	numbers := make([]float64, 0, len(day))
	shares := make([]float64, 0, len(day))
	for _, before := range day {
		number := float64(before.Themes[theme])
		numbers = append(numbers, number)
		shares = append(shares, number/float64(before.Articles))
	}
	now := c[file]
	number, articles := float64(now.Themes[theme]), float64(now.Articles)
	return min(
		deviation(number, numbers, minStdDev),
		deviation(number/articles, shares, minStdDev/articles),
	)
}

func (c Counts) HasLost(newest time.Time, theme string) bool {
	day := c.dayBefore(newest.Add(quarterHour), theme)
	return len(day) > 0 && !slices.ContainsFunc(day, func(count Count) bool {
		return count.Themes[theme] > 0
	})
}

func (c Counts) dayBefore(file time.Time, theme string) []Count {
	day := make([]Count, 0, baselineFiles)
	for i := range baselineFiles {
		count := c[file.Add(-time.Duration(i+1)*quarterHour)]
		if _, isCounted := count.Themes[theme]; isCounted {
			day = append(day, count)
		}
	}
	if float64(len(day)) < minBaselineShare*baselineFiles {
		return nil
	}
	return day
}

func deviation(value float64, baseline []float64, minStdDev float64) float64 {
	sum := 0.0
	for _, v := range baseline {
		sum += v
	}
	mean := sum / float64(len(baseline))

	variance := 0.0
	for _, v := range baseline {
		variance += (v - mean) * (v - mean)
	}
	stddev := math.Sqrt(variance / float64(len(baseline)))
	return (value - mean) / max(stddev, minStdDev)
}
