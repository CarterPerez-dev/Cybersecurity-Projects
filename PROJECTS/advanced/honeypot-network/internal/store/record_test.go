/*
©AngelaMos | 2026
record_test.go

Tests that a record is stored as a whole and once, on a real PostgreSQL

Without a server in HIVE_TEST_DATABASE_URL they are all skipped. The recipe
test-db of the Justfile starts one in Docker.

Tests:
  A record that comes again changes nothing
  A part that is refused takes no other along, and hides no outage
  The server gives up a session whose client is gone
  A late record moves no first or last sighting the wrong way
  A session that has ended stays ended

Connects to:
  record.go, pgx.go - the code under test
  pgx_test.go - has openStore(), newEvent() and newSession()
  outage.go - Explains() has to see the outage behind a refused part
*/

package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/outage"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const unknownService = types.ServiceType(99)

var tablesOfARecord = []string{
	"events", "mitre_detections", "credentials",
	"captured_files", "iocs", "attackers",
}

func newRecord(id string, at time.Time) *types.Record {
	ev := newEvent(id, at)
	ev.Detections = []*types.MITREDetection{{
		SessionID: ev.SessionID, TechniqueID: "T1105",
		ServiceType: ev.ServiceType, DetectedAt: at,
	}}
	ev.File = &types.CapturedFile{
		SessionID: ev.SessionID, Timestamp: at, SourceIP: attackerIP,
		Service: ev.ServiceType, Filename: "bot.elf", SHA256: "abc",
	}
	return &types.Record{
		Event: ev,
		Credential: &types.Credential{
			SessionID: ev.SessionID, Timestamp: at, SourceIP: attackerIP,
			ServiceType: ev.ServiceType, Username: "root",
		},
		IOCs: []*types.IOC{{
			Type: types.IOCIPv4, Value: attackerIP,
			FirstSeen: at, LastSeen: at, SightCount: 1,
		}},
		Attacker: &types.Attacker{
			IP: attackerIP, FirstSeen: at, LastSeen: at,
			TotalEvents: 1, TotalSessions: 1,
		},
	}
}

func rowsOf(t *testing.T, s *PgxStore) map[string]int {
	t.Helper()

	rows := make(map[string]int, len(tablesOfARecord))
	for _, table := range tablesOfARecord {
		var count int
		require.NoError(t, s.pool.QueryRow(
			context.Background(), "SELECT count(*) FROM "+table,
		).Scan(&count))
		rows[table] = count
	}
	return rows
}

func TestARecordIsStoredOnceHoweverOftenItComes(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	record := newRecord("one", time.Now().UTC())

	for range 3 {
		require.NoError(t, s.SaveRecord(ctx, record))
	}

	for table, rows := range rowsOf(t, s) {
		assert.Equal(t, 1, rows, table)
	}
	attacker, err := s.GetAttackerByIP(ctx, attackerIP)
	require.NoError(t, err)
	assert.EqualValues(t, 1, attacker.TotalEvents)
	assert.Equal(t, 1, attacker.TotalSessions)
	iocs, _, err := s.ListIOCs(ctx, 10, 0)
	require.NoError(t, err)
	assert.Equal(t, 1, iocs[0].SightCount)
}

func TestARefusedPartTakesNoOtherAlong(t *testing.T) {
	for refused, spoil := range map[string]func(record *types.Record){
		"events": func(record *types.Record) {
			record.Event.ServiceType = unknownService
		},
		"mitre_detections": func(record *types.Record) {
			record.Event.Detections[0].ServiceType = unknownService
		},
		"credentials": func(record *types.Record) {
			record.Credential.ServiceType = unknownService
		},
		"captured_files": func(record *types.Record) {
			record.Event.File.Service = unknownService
		},
		"iocs": func(record *types.Record) {
			record.IOCs[0].Type = types.IOCType(99)
		},
	} {
		t.Run(refused, func(t *testing.T) {
			s := openStore(t)
			record := newRecord("spoiled", time.Now().UTC())
			spoil(record)

			require.ErrorContains(t, s.SaveRecord(
				context.Background(), record,
			), "invalid input value for enum")

			for table, rows := range rowsOf(t, s) {
				want := 1
				if table == refused {
					want = 0
				}
				assert.Equal(t, want, rows, table)
			}
		})
	}
}

func TestAnOutageIsNotHiddenByARefusedPart(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	run := func(query string) func(writer) error {
		return func(w writer) error {
			_, err := w.db.Exec(ctx, query)
			return err
		}
	}

	err := s.saveAcceptedParts(ctx, []func(writer) error{
		run("SELECT nothing FROM nowhere"),
		run("SELECT pg_terminate_backend(pg_backend_pid())"),
	})

	assert.True(t, outage.Explains(err), "%v", err)
}

func TestTheServerEndsASessionWhoseClientIsGone(t *testing.T) {
	s := openStore(t)
	for name, want := range map[string]string{
		"idle_in_transaction_session_timeout": "30000",
		"tcp_keepalives_idle":                 "10",
		"tcp_keepalives_interval":             "5",
		"tcp_keepalives_count":                "3",
	} {
		var setting string
		require.NoError(t, s.pool.QueryRow(
			context.Background(),
			"SELECT setting FROM pg_settings WHERE name = $1", name,
		).Scan(&setting))
		assert.Equal(t, want, setting, name)
	}
}

func TestLateRecordsDoNotTurnTheClockBack(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	noon := time.Now().UTC().Truncate(time.Second)

	for _, age := range []time.Duration{0, time.Minute, -time.Hour} {
		require.NoError(t, s.SaveRecord(
			ctx, newRecord(age.String(), noon.Add(age)),
		))
	}

	attacker, err := s.GetAttackerByIP(ctx, attackerIP)
	require.NoError(t, err)
	assert.WithinDuration(t, noon.Add(-time.Hour), attacker.FirstSeen, 0)
	assert.WithinDuration(t, noon.Add(time.Minute), attacker.LastSeen, 0)
	iocs, _, err := s.ListIOCs(ctx, 10, 0)
	require.NoError(t, err)
	assert.WithinDuration(t, noon.Add(-time.Hour), iocs[0].FirstSeen, 0)
	assert.WithinDuration(t, noon.Add(time.Minute), iocs[0].LastSeen, 0)
}

func TestAnEndedSessionStaysEnded(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	start := newSession("ended")
	end := *start
	ended := start.StartedAt.Add(time.Minute)
	end.EndedAt = &ended

	for _, sess := range []*types.Session{start, &end, start} {
		require.NoError(t, s.SaveSession(ctx, sess))
	}

	got, err := s.GetSession(ctx, start.ID)
	require.NoError(t, err)
	require.NotNil(t, got.EndedAt)
	assert.WithinDuration(t, ended, *got.EndedAt, time.Millisecond)
}
