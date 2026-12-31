/*
©AngelaMos | 2026
entity.go

A hit as the database stores it, and what became of its alert

AttachGeoIP copies what is known about the address and leaves the rest NULL. A
new status also has to go into the constraint of the events table, which
0004_muted_status.sql has set, and into notifyStatusSchema (event.ts). Postgres
gives every event its ID. HitID is there before, so that the backend can store a
hit twice without having two events, and can find it again to note what has
become of the alert.

Key exports:
  Event - One row of the events table
  NotifyStatus - deduped is a repeat, and muted a hit on a disabled token

Connects to:
  repository.go - reads and writes events
  service.go - sets the status and attaches the location
  service.go (geoip) - Lookup is what AttachGeoIP copies
*/

package event

import (
	"encoding/json"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/geoip"
)

type NotifyStatus string

const (
	NotifyPending NotifyStatus = "pending"
	NotifySent    NotifyStatus = "sent"
	NotifyFailed  NotifyStatus = "failed"
	NotifyDeduped NotifyStatus = "deduped"
	NotifyMuted   NotifyStatus = "muted"
)

type Event struct {
	ID           int64           `db:"id"            json:"id"`
	HitID        string          `db:"hit_id"        json:"-"`
	TokenID      string          `db:"token_id"      json:"token_id"`
	TriggeredAt  time.Time       `db:"triggered_at"  json:"triggered_at"`
	SourceIP     string          `db:"source_ip"     json:"source_ip"`
	UserAgent    *string         `db:"user_agent"    json:"user_agent"`
	Referer      *string         `db:"referer"       json:"referer"`
	GeoCountry   *string         `db:"geo_country"   json:"geo_country"`
	GeoRegion    *string         `db:"geo_region"    json:"geo_region"`
	GeoCity      *string         `db:"geo_city"      json:"geo_city"`
	GeoASN       *int            `db:"geo_asn"       json:"geo_asn"`
	GeoASNOrg    *string         `db:"geo_asn_org"   json:"geo_asn_org"`
	GeoSource    *string         `db:"geo_source"    json:"geo_source"`
	Extra        json.RawMessage `db:"extra"         json:"extra"`
	NotifyStatus NotifyStatus    `db:"notify_status" json:"notify_status"`
	NotifiedAt   *time.Time      `db:"notified_at"   json:"notified_at"`
}

func (e *Event) AttachGeoIP(l geoip.Lookup) {
	e.GeoCountry = nonEmptyPtr(l.Country)
	e.GeoRegion = nonEmptyPtr(l.Region)
	e.GeoCity = nonEmptyPtr(l.City)
	e.GeoASNOrg = nonEmptyPtr(l.ASNOrg)
	e.GeoSource = nonEmptyPtr(l.Source)
	if l.ASN > 0 {
		asn := l.ASN
		e.GeoASN = &asn
		return
	}
	e.GeoASN = nil
}

func nonEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
