/*
©AngelaMos | 2026
entity.go

Alert rules, the history of alerts, and the default rules

A Rule belongs to one user and watches one topic. Its predicate is a CEL
expression that sees the payload as event, and an empty one matches every
event. Defaults returns the rules that every account is offered.

Key exports:
  Rule, HistoryRow - Rows of alert_rules and alert_history
  Defaults, DefaultRuleSeed - The default rules and their type

Connects to:
  repository.go - reads and writes the rows, and adds the defaults to an account
  handler.go - sends the rules and the history to the page
  engine.go - runs the rules and records a HistoryRow
*/

package alerts

import (
	"encoding/json"
	"time"

	"github.com/lib/pq"
)

type Rule struct {
	ID          string    `db:"id"`
	UserID      string    `db:"user_id"`
	Name        string    `db:"name"`
	Topic       string    `db:"topic"`
	Predicate   string    `db:"predicate"`
	CooldownSec int       `db:"cooldown_sec"`
	Enabled     bool      `db:"enabled"`
	CreatedAt   time.Time `db:"created_at"`
	UpdatedAt   time.Time `db:"updated_at"`
}

type HistoryRow struct {
	ID             int64           `db:"id"              json:"id"`
	RuleID         string          `db:"rule_id"         json:"rule_id"`
	UserID         string          `db:"user_id"         json:"-"`
	FiredAt        time.Time       `db:"fired_at"        json:"fired_at"`
	Payload        json.RawMessage `db:"payload"         json:"payload"`
	DeliveredTo    pq.StringArray  `db:"delivered_to"    json:"delivered_to"`
	DeliveryErrors json.RawMessage `db:"delivery_errors" json:"delivery_errors"`
}

type DefaultRuleSeed struct {
	Name        string `json:"name"`
	Topic       string `json:"topic"`
	Predicate   string `json:"predicate"`
	CooldownSec int    `json:"cooldown_sec"`
}

func Defaults() []DefaultRuleSeed {
	return []DefaultRuleSeed{
		{
			Name:        "KEV: every newly-added entry",
			Topic:       "kev_added",
			Predicate:   "",
			CooldownSec: 0,
		},
		{
			Name:        "CVE: critical (CVSS≥9 or EPSS≥0.95)",
			Topic:       "cve_new",
			Predicate:   "event.CVSS >= 9.0 || (has(event.EPSSPercentile) && event.EPSSPercentile != null && event.EPSSPercentile >= 0.95)",
			CooldownSec: 300,
		},
		{
			Name:        "Earthquake: M6.5+",
			Topic:       "earthquake",
			Predicate:   "event.properties.mag >= 6.5",
			CooldownSec: 60,
		},
		{
			Name:        "Space weather: Kp≥7 or X-class flare",
			Topic:       "space_weather",
			Predicate:   "(has(event.kp) && event.kp >= 7.0) || (has(event.xray_class) && event.xray_class.startsWith('X'))",
			CooldownSec: 3600,
		},
		{
			Name:        "Ransomware: every new victim",
			Topic:       "ransomware_victim",
			Predicate:   "",
			CooldownSec: 60,
		},
		{
			Name:        "BGP hijack: confidence≥9",
			Topic:       "bgp_hijack",
			Predicate:   "event.confidenceScore >= 9",
			CooldownSec: 300,
		},
		{
			Name:        "BTC: 1h drop ≥5%",
			Topic:       "coinbase_price",
			Predicate:   "event.symbol == 'BTC-USD' && has(event.change_pct_1h) && event.change_pct_1h <= -5.0",
			CooldownSec: 1800,
		},
		{
			Name:        "ETH: 1h drop ≥5%",
			Topic:       "coinbase_price",
			Predicate:   "event.symbol == 'ETH-USD' && has(event.change_pct_1h) && event.change_pct_1h <= -5.0",
			CooldownSec: 1800,
		},
	}
}
