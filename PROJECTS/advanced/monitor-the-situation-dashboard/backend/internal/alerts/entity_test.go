/*
©AngelaMos | 2026
entity_test.go

Tests for the default rules, with what the collectors send

Every rule gets events that it is about, and others that are just below its
limit or about something else. Each event comes twice.

Tests:
  A default rule fires on the events that its name describes and on no others
  It reports the same thing once. Only the one for KEV has no cooldown, because
    an entry is added to the catalog once anyway

Connects to:
  entity.go - Defaults() is under test
  engine_test.go - has the engine, the inbox and asSent()
  collectors - have the types of what they send
*/

package alerts_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type sample struct {
	topic              events.Topic
	alarming, ordinary []any
	repeats            int
}

func rated(cvss, epssPercentile float64) cve.Row {
	return cve.Row{CVSS: cvss, EPSSPercentile: &epssPercentile}
}

func quake(magnitude float64) usgs.Feature {
	return usgs.Feature{Properties: usgs.Properties{Mag: &magnitude}}
}

func hijack(confidence int16) cfradar.EnrichedHijack {
	return cfradar.EnrichedHijack{
		HijackEvent: cfradar.HijackEvent{Confidence: confidence},
	}
}

func samplesForTheDefaults() map[string]sample {
	const bitcoin, ether = "BTC-USD", "ETH-USD"
	return map[string]sample{
		"KEV: every newly-added entry": {
			topic:    events.TopicKEVAdded,
			alarming: []any{kev.Vulnerability{CveID: "CVE-2026-0001"}},
			repeats:  1,
		},
		"CVE: critical (CVSS≥9 or EPSS≥0.95)": {
			topic: events.TopicCVENew,
			alarming: []any{
				rated(9, 0), rated(0, cve.AlertPercentile), cve.Row{CVSS: 9},
			},
			ordinary: []any{rated(8.9, 0.94), cve.Row{CVSS: 8.9}},
		},
		"Earthquake: M6.5+": {
			topic:    events.TopicEarthquake,
			alarming: []any{quake(6.5)},
			ordinary: []any{quake(6.4)},
		},
		"Space weather: Kp≥7 or X-class flare": {
			topic: events.TopicSpaceWeather,
			alarming: []any{
				map[string]any{"kp": 7.0}, map[string]any{"xray_class": "X1.0"},
			},
			ordinary: []any{
				map[string]any{"kp": 6.67, "xray_class": "M9.9"},
				map[string]any{"bz_gsm": -20.0},
			},
		},
		"Ransomware: every new victim": {
			topic:    events.TopicRansomwareVictim,
			alarming: []any{ransomware.Victim{PostTitle: "Acme"}},
		},
		"BGP hijack: confidence≥9": {
			topic:    events.TopicBGPHijack,
			alarming: []any{hijack(9)},
			ordinary: []any{hijack(8)},
		},
		"BTC: 1h drop ≥5%": {
			topic:    events.TopicCoinbasePrice,
			alarming: []any{price(bitcoin, -5).Payload},
			ordinary: []any{
				price(bitcoin, -4.9).Payload, price(ether, -5).Payload,
				map[string]any{"symbol": bitcoin},
			},
		},
		"ETH: 1h drop ≥5%": {
			topic:    events.TopicCoinbasePrice,
			alarming: []any{price(ether, -5).Payload},
			ordinary: []any{
				price(ether, -4.9).Payload, price(bitcoin, -5).Payload,
				map[string]any{"symbol": ether},
			},
		},
	}
}

func messagesAbout(t *testing.T, r alerts.Rule, ev events.Event) int {
	t.Helper()
	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo:      &ruleStore{rules: []alerts.Rule{r}},
		Notifier:  notifier,
		Loader:    notifier,
		Cooldowns: cooldownsInMemory(t),
	})
	for range 2 {
		evaluateAll(engine, ev)
	}
	return notifier.Received(victim)
}

func TestDefaults_FireOnTheEventsTheyDescribeAndOnNoOthers(t *testing.T) {
	samples := samplesForTheDefaults()
	require.Len(t, alerts.Defaults(), len(samples))
	for _, def := range alerts.Defaults() {
		t.Run(def.Name, func(t *testing.T) {
			require.Contains(t, samples, def.Name)
			sample := samples[def.Name]
			for _, item := range sample.alarming {
				ev := asSent(t, sample.topic, item)
				require.Equal(t, 1+sample.repeats,
					messagesAbout(t, ruleFrom(def), ev), "%s", ev.Payload)
			}
			for _, item := range sample.ordinary {
				ev := asSent(t, sample.topic, item)
				require.Zero(t,
					messagesAbout(t, ruleFrom(def), ev), "%s", ev.Payload)
			}
		})
	}
}
