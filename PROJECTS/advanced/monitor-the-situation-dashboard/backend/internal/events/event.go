/*
©AngelaMos | 2026
event.go

Event that a collector sends and the event bus passes on

The payload is what the collector has found, usually as JSON already. Browsers
get only the topic and the payload of an event. The alert engine compares the
payload with the rules, and its messages also name the source and the time.

Connects to:
  topic.go - Topic says which kind of event it is
  collectors - create the events
  bus.go - passes them on
  engine.go, message.go - match them against the rules and write the alerts
*/

package events

import "time"

type Event struct {
	Topic     Topic     `json:"topic"`
	Timestamp time.Time `json:"timestamp"`
	Source    string    `json:"source"`
	Payload   any       `json:"payload"`
}
