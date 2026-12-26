// ©AngelaMos | 2026
// migrations_test.go

//go:build integration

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
