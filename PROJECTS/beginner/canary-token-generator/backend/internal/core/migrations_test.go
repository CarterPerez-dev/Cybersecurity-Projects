//go:build integration

/*
©AngelaMos | 2026
migrations_test.go

Tests for the migrations that change events which are already stored

Each one goes back to an old version of the schema. The first stores events there
and migrates again, the other goes back with an event that the old one has no
room for. Locations without a source can only have come from MaxMind.

Tests:
  An event with a location is credited to maxmind, and one without stays NULL
  The way back to a smaller column loses the AS numbers that do not fit, and
    nothing else

Connects to:
  migrations.go, 0007_geo_source.sql, 0009_geo_asn_bigint.sql - the code under
    test
  postgres.go - NewTestDB() starts the container
*/

package core_test

import (
	"database/sql"
	"testing"

	"github.com/jmoiron/sqlx"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
)

const insertToken = `
INSERT INTO tokens (id, manage_id, type, alert_channel, webhook_url,
                    created_ip, created_fp)
VALUES ('migration001', gen_random_uuid(), 'webbug', 'webhook',
        'https://example.com/hook', '203.0.113.1', 'fp');`

func TestRunMigrations_CreditsStoredLocationsToMaxMind(t *testing.T) {
	const beforeGeoSource = 6
	db := sqlx.NewDb(testutil.NewTestDB(t), "pgx")
	require.NoError(t, goose.DownTo(db.DB, "migrations", beforeGeoSource))
	db.MustExec(insertToken + `
INSERT INTO events (token_id, source_ip, geo_country, geo_asn)
VALUES ('migration001', '203.0.113.1', 'US', NULL),
       ('migration001', '203.0.113.2', NULL, 15169),
       ('migration001', '203.0.113.3', NULL, NULL)`)

	require.NoError(t, core.RunMigrations(db.DB))

	var sources []sql.NullString
	require.NoError(t, db.Select(
		&sources, `SELECT geo_source FROM events ORDER BY id`,
	))
	maxMind := sql.NullString{String: "maxmind", Valid: true}
	require.Equal(t, []sql.NullString{maxMind, maxMind, {}}, sources)
}

func TestMigrations_CanGoBackWithAnASNThatDoesNotFit(t *testing.T) {
	const beforeBigASN = 8
	db := sqlx.NewDb(testutil.NewTestDB(t), "pgx")
	db.MustExec(insertToken + `
INSERT INTO events (token_id, source_ip, geo_asn)
VALUES ('migration001', '203.0.113.1', 2147483647),
       ('migration001', '203.0.113.2', 2147483648)`)

	require.NoError(t, goose.DownTo(db.DB, "migrations", beforeBigASN))

	var numbers []sql.NullInt32
	require.NoError(t, db.Select(
		&numbers, `SELECT geo_asn FROM events ORDER BY id`,
	))
	require.Equal(
		t, []sql.NullInt32{{Int32: 2147483647, Valid: true}, {}}, numbers,
	)
}
