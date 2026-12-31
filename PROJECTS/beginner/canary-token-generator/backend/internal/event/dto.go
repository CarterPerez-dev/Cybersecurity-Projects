/*
©AngelaMos | 2026
dto.go

One hit as the manage page gets it

The location is an object of its own, and both times are in UTC. The frontend
checks the answer with eventResponseSchema (event.ts), which has to change
together with Response.

Key exports:
  Response, GeoView - A hit, and where it came from
  Event.ToResponse - Makes the Response for a row of the database

Connects to:
  handler.go (token) - converts the events of a page
  dto.go (token) - ManageResponse has a list of them
*/

package event

import (
	"encoding/json"
	"time"
)

type GeoView struct {
	Country *string `json:"country"`
	Region  *string `json:"region"`
	City    *string `json:"city"`
	ASN     *int    `json:"asn"`
	ASNOrg  *string `json:"asn_org"`
	Source  *string `json:"source"`
}

type Response struct {
	ID           int64           `json:"id"`
	TriggeredAt  time.Time       `json:"triggered_at"`
	SourceIP     string          `json:"source_ip"`
	UserAgent    *string         `json:"user_agent"`
	Referer      *string         `json:"referer"`
	Geo          GeoView         `json:"geo"`
	Extra        json.RawMessage `json:"extra"`
	NotifyStatus NotifyStatus    `json:"notify_status"`
	NotifiedAt   *time.Time      `json:"notified_at"`
}

func (e *Event) ToResponse() Response {
	return Response{
		ID:          e.ID,
		TriggeredAt: e.TriggeredAt.UTC(),
		SourceIP:    e.SourceIP,
		UserAgent:   e.UserAgent,
		Referer:     e.Referer,
		Geo: GeoView{
			Country: e.GeoCountry,
			Region:  e.GeoRegion,
			City:    e.GeoCity,
			ASN:     e.GeoASN,
			ASNOrg:  e.GeoASNOrg,
			Source:  e.GeoSource,
		},
		Extra:        e.Extra,
		NotifyStatus: e.NotifyStatus,
		NotifiedAt:   inUTC(e.NotifiedAt),
	}
}

func inUTC(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	utc := t.UTC()
	return &utc
}
