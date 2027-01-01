/*
©AngelaMos | 2026
retention_test.go

Tests for the deletion of old rows, with Postgres in a container

Each table gets three rows, and only the oldest of them has to go.

Tests:
  Refresh tokens are deleted a day after they expire
  A revoked one stays while its session has a token that has not expired
  The other tables keep their rows for 90 days
  A row that gets too old while the backend runs goes within an hour
  Run ends when its context is cancelled

Connects to:
  retention.go - the code under test
  testdb.go - starts Postgres
*/

package retention_test

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/retention"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const day = 24 * time.Hour

func TestRun_DeletesWhatIsTooOld(t *testing.T) {
	db := testdb.New(t)
	var userID, ruleID string
	require.NoError(t, db.Get(&userID, `
		INSERT INTO users (email, password_hash)
		VALUES ('user@example.com', 'x') RETURNING id`))
	require.NoError(t, db.Get(&ruleID, `
		INSERT INTO alert_rules (user_id, name, topic, predicate)
		VALUES ($1, 'r', 'kev_added', '') RETURNING id`, userID))

	now := time.Now().UTC().Truncate(time.Second)
	tables := map[string]struct {
		column string
		insert func(at time.Time) error
		ages   []time.Duration
		kept   int
	}{
		"refresh_tokens": {
			column: "expires_at",
			insert: func(at time.Time) error {
				_, err := db.Exec(`
					INSERT INTO refresh_tokens
						(user_id, token_hash, family_id, expires_at)
					VALUES ($1, gen_random_uuid(), gen_random_uuid(), $2)`,
					userID, at)
				return err
			},
			ages: []time.Duration{-7 * day, 23 * time.Hour, 25 * time.Hour},
			kept: 2,
		},
		"alert_history": {
			column: "fired_at",
			insert: func(at time.Time) error {
				_, err := db.Exec(`
					INSERT INTO alert_history (rule_id, user_id, fired_at, payload)
					VALUES ($1, $2, $3, '{}')`, ruleID, userID, at)
				return err
			},
			ages: []time.Duration{0, 89 * day, 91 * day},
			kept: 2,
		},
		"btc_eth_minute": {
			column: "minute",
			insert: func(at time.Time) error {
				_, err := db.Exec(`
					INSERT INTO btc_eth_minute (symbol, minute, open, high, low, close)
					VALUES ('BTC-USD', $1, 1, 1, 1, 1)`, at)
				return err
			},
			ages: []time.Duration{0, 89 * day, 91 * day},
			kept: 2,
		},
		"dshield_snapshots": {
			column: "ts",
			insert: func(at time.Time) error {
				_, err := db.Exec(`
					INSERT INTO dshield_snapshots (ts, kind, payload)
					VALUES ($1, 'topips', '[]')`, at)
				return err
			},
			ages: []time.Duration{0, 89 * day, 91 * day},
			kept: 2,
		},
		"gdelt_counts": {
			column: "file_time",
			insert: func(at time.Time) error {
				_, err := db.Exec(`
					INSERT INTO gdelt_counts (file_time, articles, themes)
					VALUES ($1, 0, '{}')`, at)
				return err
			},
			ages: []time.Duration{0, 89 * day, 91 * day},
			kept: 2,
		},
	}
	for name, table := range tables {
		for _, age := range table.ages {
			require.NoError(t, table.insert(now.Add(-age)), name)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- retention.Run(ctx, db, slog.New(slog.DiscardHandler))
	}()

	for name, table := range tables {
		require.Eventually(t, func() bool {
			var n int
			return db.Get(&n, `SELECT count(*) FROM `+name) == nil &&
				n < len(table.ages)
		}, 10*time.Second, 5*time.Millisecond, name)

		var kept []time.Time
		require.NoError(t, db.Select(&kept,
			`SELECT `+table.column+` FROM `+name+` ORDER BY 1 DESC`))
		require.Len(t, kept, table.kept, name)
		for i, at := range kept {
			require.True(t, at.Equal(now.Add(-table.ages[i])), name)
		}
	}
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestRun_DeletesWithinAnHourWhatGetsTooOldLater(t *testing.T) {
	db := testdb.New(t)
	synctest.Test(t, func(t *testing.T) {
		_, err := db.Exec(`
			INSERT INTO dshield_snapshots (ts, kind, payload)
			VALUES ($1, 'topips', '[]')`,
			time.Now().Add(30*time.Minute-90*day))
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan error, 1)
		go func() {
			stopped <- retention.Run(ctx, db, slog.New(slog.DiscardHandler))
		}()
		for _, left := range []int{1, 0} {
			synctest.Wait()
			var rows int
			require.NoError(t,
				db.Get(&rows, `SELECT count(*) FROM dshield_snapshots`))
			require.Equal(t, left, rows)
			time.Sleep(61 * time.Minute)
		}
		cancel()
		require.ErrorIs(t, <-stopped, context.Canceled)
	})
}

func TestRun_KeepsARevokedTokenUntilItsWholeSessionHasExpired(t *testing.T) {
	db := testdb.New(t)
	var userID string
	require.NoError(t, db.Get(&userID, `
		INSERT INTO users (email, password_hash)
		VALUES ('user@example.com', 'x') RETURNING id`))
	_, err := db.Exec(`
		INSERT INTO refresh_tokens
			(user_id, family_id, token_hash, expires_at, revoked_at)
		VALUES
			($1, $2, 'revoked', now() - interval '2 days', now()),
			($1, $2, 'stored during that', now() + interval '5 days', NULL),
			($1, $3, 'of an expired session', now() - interval '2 days', now())`,
		userID, uuid.NewString(), uuid.NewString())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- retention.Run(ctx, db, slog.New(slog.DiscardHandler))
	}()
	var kept []string
	require.Eventually(t, func() bool {
		kept = nil
		return db.Select(&kept, `
			SELECT token_hash FROM refresh_tokens ORDER BY 1`) == nil &&
			len(kept) < 3
	}, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
	require.Equal(t, []string{"revoked", "stored during that"}, kept)
}
