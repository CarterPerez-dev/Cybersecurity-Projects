// ©AngelaMos | 2026
// migrations_test.go

package core_test

import (
	"context"
	"io/fs"
	"log/slog"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/migrations"
)

func TestRunMigrations_CreatesTheSchemaOnce(t *testing.T) {
	db := testdb.Connect(t, testdb.PostgresURL(t))
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)

	files, err := fs.Glob(migrations.FS, "*.sql")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	applied := func() int {
		var n int
		require.NoError(t, db.GetContext(ctx, &n,
			`SELECT count(*) FROM goose_db_version WHERE version_id > 0`))
		return n
	}

	require.NoError(t, core.RunMigrations(ctx, db.DB, logger))
	require.Equal(t, len(files), applied())

	_, err = db.ExecContext(ctx, `
		INSERT INTO users (email, password_hash) VALUES ('a@example.com', 'x')`)
	require.NoError(t, err)

	require.NoError(t, core.RunMigrations(ctx, db.DB, logger))
	require.Equal(t, len(files), applied())

	var users int
	require.NoError(t, db.GetContext(ctx, &users, `SELECT count(*) FROM users`))
	require.Equal(t, 1, users)
}

func TestRunMigrations_UpgradesTheDataOfVersionFive(t *testing.T) {
	db := testdb.Connect(t, testdb.PostgresURL(t))
	ctx := context.Background()
	provider, err := goose.NewProvider(
		goose.DialectPostgres, db.DB, migrations.FS)
	require.NoError(t, err)
	_, err = provider.UpTo(ctx, 5)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO users (id, email, password_hash, deleted_at) VALUES
			('00000000-0000-0000-0000-000000000001', 'user@example.com', 'x', NULL),
			('00000000-0000-0000-0000-000000000002', 'new@example.com', 'x', NULL),
			('00000000-0000-0000-0000-000000000003', 'gone@example.com', 'x', now());
		INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
			SELECT id, id, id, now() FROM users WHERE email <> 'new@example.com';
		INSERT INTO alert_rules (id, user_id, name, topic, predicate)
			SELECT id, id, 'KEV: every newly-added entry', 'kev_added', ''
			  FROM users WHERE email <> 'new@example.com';
		INSERT INTO telegram_webhooks
			(user_id, webhook_uuid, secret_token, bot_token_enc, bot_token_nonce,
			 pending_link, chat_id)
			SELECT id, id, '', '', '', chat_id IS NULL, chat_id
			  FROM (SELECT id, CASE email WHEN 'new@example.com' THEN 111 END
			            AS chat_id
			          FROM users) bots;
		INSERT INTO alert_history (rule_id, user_id, payload, delivered_to,
		                           delivery_errors)
			SELECT id, id, '{}', delivered_to, delivery_errors
			  FROM users, (VALUES
			       ('{}'::text[], '{}'::jsonb),
			       ('{slack}', '{}'),
			       ('{}', '{"slack": "Post \"https://hooks.slack.com/SECRET\""}'))
			       AS fires (delivered_to, delivery_errors)
			 WHERE email = 'user@example.com';
		INSERT INTO cve_events (cve_id, last_modified, cvss_score, payload)
			SELECT id, now() - make_interval(days => age), score, '{}'
			  FROM (VALUES ('unrated long ago', 20, 0), ('rated', 5, 7.5),
			               ('unrated', 3, 0), ('rated since', 1, 9.8))
			       AS cves (id, age, score)`)
	require.NoError(t, err)

	require.NoError(t,
		core.RunMigrations(ctx, db.DB, slog.New(slog.DiscardHandler)))

	var emails []string
	require.NoError(t, db.Select(&emails,
		`SELECT email FROM users ORDER BY id`))
	require.Equal(t, []string{"user@example.com", "new@example.com"}, emails)

	rules := alerts.NewRepository(db)
	for id, want := range map[string]int{
		"00000000-0000-0000-0000-000000000001": 1,
		"00000000-0000-0000-0000-000000000002": len(alerts.Defaults()),
	} {
		require.NoError(t, rules.SeedDefaults(ctx, id))
		seeded, err := rules.ListByUser(ctx, id)
		require.NoError(t, err)
		require.Len(t, seeded, want, id)
	}

	var isLinked []bool
	require.NoError(t, db.Select(&isLinked, `
		SELECT link_code IS NULL FROM telegram_webhooks ORDER BY user_id`))
	require.Equal(t, []bool{false, true}, isLinked)

	var history []string
	require.NoError(t, db.Select(&history, `
		SELECT delivered_to::text || COALESCE(delivery_errors::text, '')
		  FROM alert_history ORDER BY id`))
	require.Equal(t, []string{"{slack}", "{}"}, history)

	var daysAgo []int
	require.NoError(t, db.Select(&daysAgo, `
		SELECT extract(day FROM now() - last_modified)::int FROM cve_events
		 ORDER BY cve_id`))
	require.Equal(t, []int{5, 3, 3, 20}, daysAgo)

	var keepsTicks bool
	require.NoError(t, db.Get(&keepsTicks,
		`SELECT to_regclass('btc_eth_ticks') IS NOT NULL`))
	require.False(t, keepsTicks)
}
