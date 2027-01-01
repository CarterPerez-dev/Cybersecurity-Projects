// ©AngelaMos | 2026
// outage.go

package outage

import "time"

// Outage is an outage as the dashboard stores, streams and matches it in alert
// rules. A source fills in what it knows: Cloudflare Radar the cause, IODA the
// share of the country's networks that were down at the worst moment.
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
