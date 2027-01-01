/*
©AngelaMos | 2026
broadcaster.go

Adapter through which the event bus sends to the hub

Connects to:
  persister.go (bus) - has the interface Broadcaster, which the bus expects
  hub.go - sends the event to the browsers
  main.go - gives it to the bus
*/

package ws

import "github.com/carterperez-dev/monitor-the-situation/backend/internal/events"

type HubBroadcaster struct {
	Hub *Hub
}

func (b HubBroadcaster) Broadcast(topic string, payload []byte) {
	b.Hub.Broadcast(events.Topic(topic), payload)
}
