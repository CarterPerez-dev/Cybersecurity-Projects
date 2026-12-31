/*
©AngelaMos | 2026
migrations_test.go

Tests for the migrations, on tables that already have data

databaseOfVersion stops at an older migration, in a Postgres in a container. A
test fills the tables as they were then, runs the remaining migrations and
looks at the rows, mostly through the repositories that read them today.

Tests:
  Every migration runs once, and a second start keeps the data
  A headline is listed once, with its first time, and then gets its article
  Old outages belong to Radar, and those of IODA go when 0018 is undone
  The history of alerts keeps the fields of a victim that the page shows
  Accounts, rules, bots, history and CVEs of version 5 are brought up to date

Connects to:
  migrations.go, embed.go - the code under test
  repo.go, repository.go - those of wikipedia, outage, state and alerts are used
  testdb.go - starts Postgres
*/

package core_test

import (
	"context"
	"io/fs"
	"log/slog"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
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

func newProvider(t *testing.T, db *sqlx.DB) *goose.Provider {
	t.Helper()
	provider, err := goose.NewProvider(
		goose.DialectPostgres, db.DB, migrations.FS)
	require.NoError(t, err)
	return provider
}

func databaseOfVersion(t *testing.T, version int64) *sqlx.DB {
	t.Helper()
	db := testdb.Connect(t, testdb.PostgresURL(t))
	_, err := newProvider(t, db).UpTo(context.Background(), version)
	require.NoError(t, err)
	return db
}

func TestRunMigrations_ListsEachHeadlineOnceWithItsArticle(t *testing.T) {
	const (
		dies  = "Raoni Metuktire dies."
		quake = "An earthquake kills at least 64 people."
	)
	db := databaseOfVersion(t, 15)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for id, row := range map[string]struct {
		source, headline, slug string
		hoursAgo               int
	}{
		"a": {"wiki_itn", dies, "Indigenous_peoples_in_Brazil", 1},
		"b": {"wiki_itn", dies, "Indigenous_peoples_of_Brazil", 3},
		"c": {"wiki_itn", quake, "2026_Huining_earthquake", 2},
		"d": {"wiki_itn", "Error reports", "Wikipedia:Main_Page/Errors", 2},
		"e": {"gdelt_spike", quake, "", 2},
	} {
		_, err := db.Exec(`
			INSERT INTO world_events (id, source, occurred_at, headline, payload)
			VALUES ($1, $2, $3, $4,
			        jsonb_build_object('slug', $5::text, 'rev_id', 7))`,
			id, row.source, now.Add(-time.Duration(row.hoursAgo)*time.Hour),
			row.headline, row.slug)
		require.NoError(t, err)
	}

	require.NoError(t,
		core.RunMigrations(ctx, db.DB, slog.New(slog.DiscardHandler)))

	news := wikipedia.NewRepo(db)
	changed, err := news.StoreRevision(ctx, 7, []wikipedia.Headline{
		{Slug: "Raoni_Metuktire", Text: dies, OccurredAt: now},
		{Slug: "2026_Huining_earthquake", Text: quake, OccurredAt: now},
	})
	require.NoError(t, err)
	require.Empty(t, changed)
	listed, err := news.Recent(ctx, 10)
	require.NoError(t, err)
	for i := range listed {
		listed[i].OccurredAt = listed[i].OccurredAt.UTC()
	}
	require.Equal(t, []wikipedia.Headline{
		{
			ID:         "c",
			Slug:       "2026_Huining_earthquake",
			Text:       quake,
			OccurredAt: now.Add(-2 * time.Hour),
		},
		{
			ID:         "b",
			Slug:       "Raoni_Metuktire",
			Text:       dies,
			OccurredAt: now.Add(-3 * time.Hour),
		},
	}, listed)

	var spikes int
	require.NoError(t, db.Get(&spikes, `
		SELECT count(*) FROM world_events WHERE source = 'gdelt_spike'`))
	require.Equal(t, 1, spikes)
}

func TestRunMigrations_ListsNewsOnceWhateverItsEarlierWordingsWere(
	t *testing.T,
) {
	const (
		won     = "The Knicks win the NBA Finals."
		wonOver = "The Knicks defeat the Spurs to win the NBA Finals."
		cup     = "The Hurricanes win the Stanley Cup."
	)
	db := databaseOfVersion(t, 15)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for id, row := range map[string]struct {
		headline, slug string
		hoursAgo       int
	}{
		"a": {won, "New_York_Knicks", 5},
		"b": {wonOver, "New_York_Knicks", 2},
		"c": {cup, "Carolina_Hurricanes", 3},
	} {
		_, err := db.Exec(`
			INSERT INTO world_events (id, source, occurred_at, headline, payload)
			VALUES ($1, 'wiki_itn', $2, $3,
			        jsonb_build_object('slug', $4::text, 'rev_id', 7))`,
			id, now.Add(-time.Duration(row.hoursAgo)*time.Hour),
			row.headline, row.slug)
		require.NoError(t, err)
	}

	require.NoError(t,
		core.RunMigrations(ctx, db.DB, slog.New(slog.DiscardHandler)))

	news := wikipedia.NewRepo(db)
	texts := func() []string {
		listed, err := news.Recent(ctx, 10)
		require.NoError(t, err)
		out := make([]string, 0, len(listed))
		for _, headline := range listed {
			out = append(out, headline.Text)
		}
		return out
	}
	require.Equal(t, []string{wonOver, cup}, texts())

	_, err := news.StoreRevision(ctx, 7, []wikipedia.Headline{
		{Slug: "2026_NBA_Finals", Text: wonOver, OccurredAt: now},
		{Slug: "2026_Stanley_Cup_Final", Text: cup, OccurredAt: now},
	})
	require.NoError(t, err)
	require.Equal(t, []string{wonOver, cup}, texts())
}

func TestRunMigrations_StoredOutagesAreFromRadar(t *testing.T) {
	db := databaseOfVersion(t, 17)
	_, err := db.Exec(`
		INSERT INTO outage_events (id, started_at, payload)
		VALUES ('550', now(), '{"id": "550"}')`)
	require.NoError(t, err)

	require.NoError(t, core.RunMigrations(
		t.Context(), db.DB, slog.New(slog.DiscardHandler)))

	for source, stored := range map[string]int{
		cfradar.Name: 1, ioda.Name: 0,
	} {
		outages, err := outage.NewRepo(db, source).Recent(t.Context(), 10)
		require.NoError(t, err)
		require.Len(t, outages, stored, source)
	}
}

func TestRunMigrations_OutagesKeepTheirSourceAfterGoingBack(t *testing.T) {
	db := testdb.New(t)
	repos := map[string]*outage.Repo{}
	store := func(source string) {
		require.NoError(t, repos[source].Upsert(t.Context(), outage.Outage{
			ID:        source + "-PY",
			StartDate: time.Now(),
			Locations: []string{"PY"},
			ASNs:      []int64{},
		}))
	}
	listed := func(source string) int {
		outages, err := repos[source].Recent(t.Context(), 10)
		require.NoError(t, err)
		return len(outages)
	}
	polls := state.NewRepo(db)
	for _, source := range []string{cfradar.Name, ioda.Name} {
		repos[source] = outage.NewRepo(db, source)
		store(source)
		polls.RecordSuccess(t.Context(), source, 1)
	}

	_, err := newProvider(t, db).DownTo(t.Context(), 17)
	require.NoError(t, err)
	require.NoError(t, core.RunMigrations(
		t.Context(), db.DB, slog.New(slog.DiscardHandler)))
	for source, stored := range map[string]int{
		cfradar.Name: 1, ioda.Name: 0,
	} {
		require.Equal(t, stored, listed(source), source)
		lastPoll, err := polls.LastSuccess(t.Context(), source)
		require.NoError(t, err)
		require.Equal(t, stored == 0, lastPoll.Unix() == 0,
			"%s is asked for the last weeks if it has no outages", source)
	}

	store(ioda.Name)
	require.Equal(t, 1, listed(cfradar.Name))
	require.Equal(t, 1, listed(ioda.Name))
}

func TestRunMigrations_TheAlertHistoryKeepsWhatThePageShowsOfAVictim(
	t *testing.T,
) {
	db := databaseOfVersion(t, 18)
	ctx := context.Background()
	_, err := db.Exec(`
		INSERT INTO users (id, email, password_hash) VALUES
			('00000000-0000-0000-0000-000000000001', 'user@example.com', 'x');
		INSERT INTO alert_rules (id, user_id, name, topic, predicate)
			SELECT id, id, 'any', 'ransomware_victim', '' FROM users;
		INSERT INTO alert_history (rule_id, user_id, payload, delivered_to)
			SELECT id, id, payload, '{slack}'
			  FROM users, (VALUES
			       ('{"post_title": "Acme", "group_name": "qilin",
			          "discovered": "2026-12-26T14:13:16Z", "country": "US",
			          "activity": "Healthcare", "website": "acme.example",
			          "description": "their files"}'::jsonb),
			       ('{"cveID": "CVE-2026-1", "description": "a flaw"}'),
			       ('{}')) AS fires (payload)`)
	require.NoError(t, err)

	require.NoError(t,
		core.RunMigrations(ctx, db.DB, slog.New(slog.DiscardHandler)))

	var payloads []string
	require.NoError(t, db.Select(&payloads,
		`SELECT payload FROM alert_history ORDER BY id`))
	require.Len(t, payloads, 3)
	require.JSONEq(t, `{"post_title": "Acme", "group_name": "qilin",
		"discovered": "2026-12-26T14:13:16Z", "country": "US"}`, payloads[0])
	require.JSONEq(t,
		`{"cveID": "CVE-2026-1", "description": "a flaw"}`, payloads[1])
	require.JSONEq(t, `{}`, payloads[2])
}

func TestRunMigrations_UpgradesTheDataOfVersionFive(t *testing.T) {
	db := databaseOfVersion(t, 5)
	ctx := context.Background()
	_, err := db.Exec(`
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
