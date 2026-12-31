//go:build integration

/*
©AngelaMos | 2026
migrations_test.go

Test for the migration that adds geo_source to the events table

It goes back to version 6, stores events without that column and migrates again.
Locations from that time can only have come from MaxMind.

Tests:
  An event with a location is credited to maxmind, and one without stays NULL

Connects to:
  migrations.go, 0007_geo_source.sql - the code under test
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

func TestRunMigrations_CreditsStoredLocationsToMaxMind(t *testing.T) {
	const beforeGeoSource = 6
	db := sqlx.NewDb(testutil.NewTestDB(t), "pgx")
	require.NoError(t, goose.DownTo(db.DB, "migrations", beforeGeoSource))
	db.MustExec(`
INSERT INTO tokens (id, manage_id, type, alert_channel, webhook_url,
                    created_ip, created_fp)
VALUES ('migration001', gen_random_uuid(), 'webbug', 'webhook',
        'https://example.com/hook', '203.0.113.1', 'fp');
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
