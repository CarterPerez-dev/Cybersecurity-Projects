/*
©AngelaMos | 2026
outage.go

Internet outage as the dashboard stores, streams and lists it

Two feeds report outages, and each fills in what it knows: Cloudflare Radar the
cause and the ASNs, IODA the share of the country's networks that were down at
the worst moment. EndDate is nil while the outage goes on. Browsers and alert
rules get the JSON of this type, and the table keeps it as the payload.

Connects to:
  client.go (cfradar), signal.go (ioda) - make outages from what they read
  tracker.go, repo.go - announce the outages and store them
  subject.go - names the fields that an alert shows
  geo.types.ts - describes the same JSON in the frontend
*/

package outage

import "time"

type Outage struct {
	ID              string     `json:"id"`
	StartDate       time.Time  `json:"startDate"`
	EndDate         *time.Time `json:"endDate"`
	Locations       []string   `json:"locations"`
	ASNs            []int64    `json:"asns"`
	Reason          string     `json:"reason"`
	OutageType      string     `json:"outageType"`
	NetworksDownPct int        `json:"networksDownPct,omitempty"`
}
