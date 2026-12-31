/*
©AngelaMos | 2026
baseline_test.go

Tests for the score of a theme

zScore fills the hours before a file with a few counts that repeat, so the
expected scores can be worked out by hand.

Tests:
  The score is 0 until the files before cover almost a whole day
  A file that was not read, or not for this theme, is left out of the baseline
  The score is the distance from the mean in standard deviations
  A single article about a rare theme scores no more than 1
  More articles about everything score 0, and so do fewer about the rest

Connects to:
  baseline.go - the code under test
  client_test.go, collector_test.go - use terror() as well
*/

package gdelt_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
)

const filesPerDay = 24 * 4

func terror(count, articles int) gdelt.Count {
	return gdelt.Count{
		Articles: articles, Themes: map[string]int{"TERROR": count},
	}
}

func zScore(now gdelt.Count, files int, before ...gdelt.Count) float64 {
	file := time.Date(2026, 12, 21, 11, 30, 0, 0, time.UTC)
	counts := gdelt.Counts{file: now}
	for i := range files {
		earlier := file.Add(-time.Duration(i+1) * quarterHour)
		counts[earlier] = before[i%len(before)]
	}
	return counts.ZScore(file, "TERROR")
}

func TestZScore_IsZeroUntilTheBaselineCoversADay(t *testing.T) {
	for files, isScored := range map[int]bool{
		0: false, 1: false, filesPerDay / 2: false,
		filesPerDay * 8 / 10:  false,
		filesPerDay * 19 / 20: true, filesPerDay: true,
	} {
		z := zScore(terror(500, 1000), files, terror(100, 1000))
		require.Equal(t, isScored, z > 0, "%d files", files)
	}
}

func TestZScore_IgnoresFilesWithoutACount(t *testing.T) {
	unread, ofOtherThemes := gdelt.Count{}, gdelt.Count{
		Articles: 1000, Themes: map[string]int{"ECON_BANKRUPTCY": 1},
	}
	for _, missing := range []gdelt.Count{unread, ofOtherThemes} {
		day := []gdelt.Count{missing}
		for range filesPerDay - 1 {
			day = append(day, terror(100, 1000))
		}
		require.InDelta(t, 5,
			zScore(terror(105, 1000), filesPerDay, day...), 0.0001)
		require.Zero(t, zScore(terror(500, 1000), filesPerDay,
			missing, terror(100, 1000)))
	}
}

func TestZScore_MeasuresTheDistanceInStandardDeviations(t *testing.T) {
	for name, tc := range map[string]struct {
		before []gdelt.Count
		now    gdelt.Count
		want   float64
	}{
		"varied": {
			[]gdelt.Count{terror(90, 1000), terror(110, 1000)},
			terror(130, 1000), 3,
		},
		"below": {
			[]gdelt.Count{terror(90, 1000), terror(110, 1000)},
			terror(80, 1000), -2,
		},
		"always the same": {
			[]gdelt.Count{terror(100, 1000)}, terror(101, 1000), 1,
		},
		"never": {[]gdelt.Count{terror(0, 1000)}, terror(1, 1000), 1},
		"rare, then many": {
			[]gdelt.Count{
				terror(0, 1000), terror(0, 1000), terror(0, 1000),
				terror(1, 1000),
			},
			terror(12, 1000), 11.75,
		},
		"more articles about everything": {
			[]gdelt.Count{terror(45, 450), terror(55, 550)},
			terror(150, 1500), 0,
		},
		"fewer articles about everything else": {
			[]gdelt.Count{terror(90, 1000), terror(110, 1000)},
			terror(100, 400), 0,
		},
	} {
		require.InDelta(t, tc.want,
			zScore(tc.now, filesPerDay, tc.before...), 0.0001, name)
	}
}
