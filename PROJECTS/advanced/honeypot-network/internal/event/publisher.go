/*
©AngelaMos | 2026
publisher.go

The way in for everything the honeypots capture

New takes addresses and ports from the session, so a service cannot
forget them. Publish puts an event on the bus and then holds its caller
up for as long as the address is over its budget. A client that floods
a service is slowed down to a rate that storage can follow and cannot
push the events of other clients out of the queue. A disconnect never
waits, because it leaves nobody to slow down. The error says that the
client would have to wait but the context has ended. The event is
published in any case.
*/

package event

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type Budget interface {
	Wait(ctx context.Context, ip string, tokens int) error
}

type Publisher struct {
	bus    *Bus
	budget Budget
}

func NewPublisher(bus *Bus, budget Budget) *Publisher {
	return &Publisher{bus: bus, budget: budget}
}

func New(
	sess *types.Session,
	kind types.EventType,
	data any,
	tags ...string,
) *types.Event {
	var serviceData json.RawMessage
	if data != nil {
		serviceData, _ = json.Marshal(data)
	}

	return &types.Event{
		ID:            uuid.Must(uuid.NewV7()).String(),
		SessionID:     sess.ID,
		SensorID:      sess.SensorID,
		Timestamp:     time.Now().UTC(),
		ServiceType:   sess.ServiceType,
		EventType:     kind,
		SourceIP:      sess.SourceIP,
		SourcePort:    sess.SourcePort,
		DestPort:      sess.DestPort,
		Protocol:      types.ProtocolTCP,
		SchemaVersion: config.SchemaVersion,
		Tags:          tags,
		ServiceData:   serviceData,
	}
}

func (p *Publisher) Publish(
	ctx context.Context, ev *types.Event,
) error {
	p.bus.Publish(topicOf(ev.EventType), ev)
	if ev.EventType == types.EventDisconnect {
		return nil
	}

	return p.budget.Wait(
		ctx, ev.SourceIP, 1+capturedBytes(ev)/config.DefaultEventUnit,
	)
}

func topicOf(kind types.EventType) string {
	switch kind {
	case types.EventConnect:
		return config.TopicConnect
	case types.EventDisconnect:
		return config.TopicDisconnect
	case types.EventLoginSuccess, types.EventLoginFailed:
		return config.TopicAuth
	case types.EventExploit:
		return config.TopicExploit
	case types.EventScan:
		return config.TopicScan
	case types.EventFileUpload, types.EventFileDownload:
		return config.TopicFile
	default:
		return config.TopicCommand
	}
}
