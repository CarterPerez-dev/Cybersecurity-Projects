/*
©AngelaMos | 2026
persister.go

Interfaces through which the event bus saves events and sends them to browsers

Key exports:
  Persister - Keeps an event for pages that open later
  Broadcaster - Sends an event to the browsers that are connected
  Broadcast - A topic with its payload, which only bus_test.go uses

Connects to:
  bus.go - calls both for each event, and leaves out one that is nil
  persister.go (snapshot) - implements Persister
  broadcaster.go - implements Broadcaster
*/

package bus

import "github.com/carterperez-dev/monitor-the-situation/backend/internal/events"

type Persister interface {
	Save(topic events.Topic, payload []byte)
}

type Broadcaster interface {
	Broadcast(topic string, payload []byte)
}

type Broadcast struct {
	Topic   string
	Payload []byte
}
