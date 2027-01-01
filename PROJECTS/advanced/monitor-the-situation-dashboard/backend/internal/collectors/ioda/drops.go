// ©AngelaMos | 2026
// drops.go

package ioda

import (
	"slices"
	"time"
)

// Nothing on the Internet begins in this many countries within the same ten
// minutes. If IODA reports it, its own probes have failed, and asking for the
// signal of each country would be hundreds of requests for nothing.
const maxCountriesAtOnce = 20

// Drop is an entry in IODA's list of countries where fewer networks answer than
// usual. End is the time of the request as long as IODA regards it as open.
type Drop struct {
	Country string
	Start   time.Time
	End     time.Time
}

func withoutFailures(drops []Drop) []Drop {
	countries := map[time.Time]int{}
	for _, d := range drops {
		countries[d.Start]++
	}
	return slices.DeleteFunc(drops, func(d Drop) bool {
		return countries[d.Start] >= maxCountriesAtOnce
	})
}
