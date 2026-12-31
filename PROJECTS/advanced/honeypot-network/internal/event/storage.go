/*
©AngelaMos | 2026
storage.go

Keeps what the processor has enriched

A pool of workers turns every event into a record: the event itself, the
login, the upload, the indicators and the techniques in it, and what it
says about the attacker. The store takes a record as a whole, and only
once. While it is away, a worker keeps its record and tries again, and
the others wait in the queue of the bus. The workers finish once that
bus is shut down and everything queued on it is stored, or when the
context ends.
*/

package event

import (
	"context"
	"encoding/json"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/outage"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type Intelligence interface {
	Extract(ev *types.Event) []*types.IOC
	ToolFamily(ev *types.Event) string
}

type DataStore interface {
	SaveRecord(ctx context.Context, record *types.Record) error
}

type Storage struct {
	workers int
	store   DataStore
	intel   Intelligence
	logger  zerolog.Logger
	records <-chan *types.Event
}

func NewStorage(
	workers int,
	records *Bus,
	store DataStore,
	intel Intelligence,
	logger zerolog.Logger,
) *Storage {
	return &Storage{
		workers: workers,
		store:   store,
		intel:   intel,
		logger:  logger,
		records: records.Subscribe(
			config.DefaultEventBusBuffer, config.TopicAll,
		),
	}
}

func (s *Storage) Start(ctx context.Context) error {
	err := consume(ctx, s.workers, s.records, s.save)
	if left := len(s.records); left > 0 {
		s.logger.Error().
			Int("events", left).
			Msg("events lost, the end came before the database")
	}
	return err
}

func (s *Storage) save(ctx context.Context, ev *types.Event) {
	record := s.recordOf(ev)
	err := outage.Outlast(ctx, func(ctx context.Context) error {
		return s.store.SaveRecord(ctx, record)
	}, s.wait)
	if err != nil {
		s.logger.Error().
			Err(err).
			Str("event_id", ev.ID).
			Str("session_id", ev.SessionID).
			Msg("failed to persist")
	}
}

func (s *Storage) wait(err error) {
	s.logger.Warn().
		Err(err).
		Msg("the database is away, events wait for it")
}

func (s *Storage) recordOf(ev *types.Event) *types.Record {
	record := &types.Record{
		Event:      ev,
		Credential: extractCredential(ev),
		Attacker:   buildAttacker(ev),
	}
	if s.intel != nil {
		record.IOCs = s.intel.Extract(ev)
		record.Attacker.ToolFamily = s.intel.ToolFamily(ev)
	}
	return record
}

func extractCredential(ev *types.Event) *types.Credential {
	if ev.EventType != types.EventLoginSuccess &&
		ev.EventType != types.EventLoginFailed {
		return nil
	}

	var login struct {
		Username   string  `json:"username"`
		Password   *string `json:"password"`
		PublicKey  string  `json:"public_key"`
		AuthMethod string  `json:"auth_method"`
	}
	if json.Unmarshal(ev.ServiceData, &login) != nil {
		return nil
	}
	return &types.Credential{
		SessionID:   ev.SessionID,
		Timestamp:   ev.Timestamp,
		ServiceType: ev.ServiceType,
		SourceIP:    ev.SourceIP,
		Username:    login.Username,
		Password:    login.Password,
		PublicKey:   login.PublicKey,
		AuthMethod:  login.AuthMethod,
		Success:     ev.EventType == types.EventLoginSuccess,
	}
}

func buildAttacker(ev *types.Event) *types.Attacker {
	a := &types.Attacker{
		IP:          ev.SourceIP,
		FirstSeen:   ev.Timestamp,
		LastSeen:    ev.Timestamp,
		TotalEvents: 1,
	}
	if ev.EventType.OpensSession() {
		a.TotalSessions = 1
	}
	if ev.Geo != nil {
		a.Geo = *ev.Geo
	}
	return a
}
