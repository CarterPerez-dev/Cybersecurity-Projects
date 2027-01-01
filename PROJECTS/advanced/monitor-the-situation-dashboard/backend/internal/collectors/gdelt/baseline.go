/*
©AngelaMos | 2026
baseline.go

Tells how unusual the number of articles about a theme is

ZScore compares a file with those of the 24 hours before, in standard
deviations. It returns the lower of two scores, one for the number of articles
and one for their share of all articles. With the number alone, almost every
theme would spike on a Monday morning, and with the share alone a war would at
the weekend. The score is 0 until the day before is almost complete, because
next to a single night every morning looks unusual.

Key exports:
  Count - Articles in a file and about each theme, empty if it cannot be read
  Counts - A Count for the time of each file, with ZScore() and HasLost()

Connects to:
  collector.go - scores each new file and asks which themes have disappeared
  client.go - CountArticles() returns a Count
  repo.go - stores the counts and loads them again
*/

package gdelt

import (
	"math"
	"slices"
	"time"
)

const (
	baselineFiles    = 24 * 4
	minBaselineShare = 0.9

	minStdDev = 1.0
)

type Count struct {
	Articles int
	Themes   map[string]int
}

type Counts map[time.Time]Count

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
