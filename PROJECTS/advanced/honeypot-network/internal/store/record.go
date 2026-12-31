/*
©AngelaMos | 2026
record.go

Stores everything that one event leaves behind, as a whole and once

The parts of a record are written in one transaction, after the event
itself. An event that is there already was stored with all its parts, so
a record can be repeated when nobody knows whether it arrived.

All parts travel together, because a round trip for each would cost most
of the time. Attackers choose most of what they hold, and one part that
PostgreSQL refuses must not take the others along. The record is then
written again, with a savepoint for each part.
*/

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/CarterPerez-dev/hive/internal/outage"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type writer struct {
	db interface {
		Exec(
			ctx context.Context, query string, args ...any,
		) (pgconn.CommandTag, error)
	}
}

type parcel struct {
	pgx.Batch
}

func (p *parcel) Exec(
	_ context.Context, query string, args ...any,
) (pgconn.CommandTag, error) {
	p.Queue(query, args...)
	return pgconn.CommandTag{}, nil
}

func (s *PgxStore) SaveRecord(
	ctx context.Context, record *types.Record,
) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		isNew, err := writer{tx}.insertNewEvent(ctx, record.Event)
		if err != nil || !isNew {
			return err
		}

		parts := &parcel{}
		for _, write := range partsOf(ctx, record) {
			if err := write(writer{parts}); err != nil {
				return err
			}
		}
		return tx.SendBatch(ctx, &parts.Batch).Close()
	})
	if err == nil || outage.Explains(err) {
		return err
	}
	return s.saveAcceptedParts(ctx, append(
		[]func(writer) error{func(w writer) error {
			_, err := w.insertNewEvent(ctx, record.Event)
			return err
		}}, partsOf(ctx, record)...,
	))
}

func (s *PgxStore) saveAcceptedParts(
	ctx context.Context, parts []func(writer) error,
) error {
	var refused []error
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		refused = nil
		for _, write := range parts {
			err := pgx.BeginFunc(ctx, tx, func(part pgx.Tx) error {
				return write(writer{part})
			})
			if outage.Explains(err) {
				return err
			}
			if err != nil {
				refused = append(refused, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return errors.Join(refused...)
}

func partsOf(
	ctx context.Context, record *types.Record,
) []func(writer) error {
	var parts []func(writer) error
	for _, d := range record.Event.Detections {
		parts = append(parts, func(w writer) error {
			return w.InsertDetection(ctx, d)
		})
	}
	if record.Credential != nil {
		parts = append(parts, func(w writer) error {
			return w.InsertCredential(ctx, record.Credential)
		})
	}
	if record.Event.File != nil {
		parts = append(parts, func(w writer) error {
			return w.InsertFile(ctx, record.Event.File)
		})
	}
	return append(parts,
		func(w writer) error { return w.UpsertIOCs(ctx, record.IOCs) },
		func(w writer) error { return w.UpsertAttacker(ctx, record.Attacker) },
	)
}

func (w writer) insertNewEvent(
	ctx context.Context, ev *types.Event,
) (isNew bool, err error) {
	inserted, err := w.db.Exec(ctx, insertEvent, eventValues(ev)...)
	if err != nil {
		return false, fmt.Errorf("inserting event: %w", err)
	}
	return inserted.RowsAffected() > 0, nil
}
