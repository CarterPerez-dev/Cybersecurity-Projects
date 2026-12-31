/*
©AngelaMos | 2026
drops.go

Drops on the list of IODA, without those that IODA caused itself

A Drop means that fewer networks of a country than usual answered. While it is
open, its End is the time of the request. If 20 or more countries drop at the
same moment, the probes of IODA have failed, and withoutFailures removes them.

Connects to:
  client.go - FetchDrops() returns the drops
  collector.go - countriesToRead() removes the failures from both lists
*/

package ioda

import (
	"slices"
	"time"
)

const maxCountriesAtOnce = 20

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
