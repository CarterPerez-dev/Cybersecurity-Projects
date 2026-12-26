// ©AngelaMos | 2026
// persister.go

package bus

import "github.com/carterperez-dev/monitor-the-situation/backend/internal/events"

type Persister interface {
	// Save must not wait for a database. The bus delivers nothing until it
	// returns.
	Save(topic events.Topic, payload []byte)
}

type Broadcaster interface {
	Broadcast(topic string, payload []byte)
}

type Broadcast struct {
	Topic   string
	Payload []byte
}
