/*
©AngelaMos | 2026
subscriber.go

What the hub knows about a connection: its topics, its buffer, how to close it

Connects to:
  hub.go - makes one for each connection and puts the messages into its buffer
*/

package ws

import "github.com/carterperez-dev/monitor-the-situation/backend/internal/events"

type subscriber struct {
	topics    map[events.Topic]struct{}
	msgs      chan []byte
	closeSlow func()
}

func newSubscriber(
	topics []events.Topic,
	bufSize int,
	closeSlow func(),
) *subscriber {
	t := make(map[events.Topic]struct{}, len(topics))
	for _, top := range topics {
		t[top] = struct{}{}
	}
	return &subscriber{
		topics:    t,
		msgs:      make(chan []byte, bufSize),
		closeSlow: closeSlow,
	}
}
