/*
©AngelaMos | 2026
journal.go

Background writer that keeps sessions in the store

The tracker reports a session from the goroutine that serves the
client, before it has been greeted. Record therefore only queues a
copy, and a database that stalls or is away delays the journal
instead of the honeypot. A write is repeated until the database
takes it. A single writer keeps the order, so the last thing stored
about a session is its end.
*/

package session

import (
	"context"
	"sync"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/outage"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type Store interface {
	SaveSession(ctx context.Context, sess *types.Session) error
}

type Journal struct {
	store  Store
	logger zerolog.Logger

	mu     sync.RWMutex
	closed bool
	queue  chan types.Session
}

func NewJournal(store Store, logger zerolog.Logger) *Journal {
	return &Journal{
		store:  store,
		logger: logger,
		queue:  make(chan types.Session, config.DefaultEventBusBuffer),
	}
}

func (j *Journal) Record(sess *types.Session) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	if j.closed {
		return
	}

	select {
	case j.queue <- *sess:
	default:
		j.logger.Error().
			Str("session_id", sess.ID).
			Msg("session lost, storage cannot keep up")
	}
}

func (j *Journal) Start(ctx context.Context) error {
	for sess := range j.queue {
		j.save(ctx, &sess)
	}
	return nil
}

func (j *Journal) save(ctx context.Context, sess *types.Session) {
	err := outage.Outlast(ctx, func(ctx context.Context) error {
		return j.store.SaveSession(ctx, sess)
	}, j.wait)
	if err != nil {
		j.logger.Error().Err(err).
			Str("session_id", sess.ID).
			Msg("failed to persist session")
	}
}

func (j *Journal) wait(err error) {
	j.logger.Warn().Err(err).
		Msg("the database is away, sessions wait for it")
}

func (j *Journal) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()

	if !j.closed {
		j.closed = true
		close(j.queue)
	}
}
