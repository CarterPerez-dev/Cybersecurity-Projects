/*
©AngelaMos | 2026
migrate_test.go

Tests for the migrations, nearly all on an empty PostgreSQL database

Without PostgreSQL those are skipped, and only the test of a silent
database runs. `just test-db` starts one in a container.

Tests:
  Several sensors can migrate one database at the same time
  A database that accepts a connection and stays silent is given up
  The sources of the locations outlive a rollback
  Locations that were stored without a source are those of MaxMind
  Every migration can be rolled back and applied again

Connects to:
  migrate.go - the code under test
  migrations.go - has the migrations, and the lock for several sensors
  database.go (testkit) - EmptyDatabase() creates a database for each test
  pgx.go - stores and reads the sources of the locations
*/

package cli

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const versionWithoutSources = 13

func emptyDatabaseConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg := config.Default()
	cfg.Database.DSN = testkit.EmptyDatabase(t)
	return cfg
}

func createVersionTable(m *goose.Provider) error {
	_, err := m.GetDBVersion(context.Background())
	return err
}

func TestSensorsCanMigrateTheSameDatabaseAtOnce(t *testing.T) {
	cfg := emptyDatabaseConfig(t)
	require.NoError(t, withMigrations(cfg, createVersionTable))
	logger := zerolog.Nop()

	const sensors = 4
	results := make(chan error, sensors)
	for range sensors {
		go func() {
			results <- applyMigrations(
				context.Background(), cfg, &logger,
			)
		}()
	}
	for range sensors {
		require.NoError(t, <-results)
	}
}

func TestSilentDatabaseIsGivenUp(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	cfg := config.Default()
	cfg.Database.DSN = fmt.Sprintf(
		"postgres://hive:hive@%s/hive?sslmode=disable", silent.Addr(),
	)
	cfg.Database.ConnTimeout = testkit.Tick

	logger := zerolog.Nop()
	result := make(chan error, 1)
	go func() {
		result <- applyMigrations(context.Background(), cfg, &logger)
	}()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(testkit.Timeout):
		t.Fatal("still waiting for the database")
	}
}

func TestSourcesOfLocationsOutliveARollback(t *testing.T) {
	ctx := context.Background()
	cfg := emptyDatabaseConfig(t)
	logger := zerolog.Nop()
	require.NoError(t, applyMigrations(ctx, cfg, &logger))
	pgStore, err := store.NewPgxStore(ctx, cfg.Database)
	require.NoError(t, err)
	defer pgStore.Close()
	require.NoError(t, pgStore.AddGeoSource(ctx, config.DBIP))
	require.NoError(t, pgStore.UpsertAttacker(ctx, &types.Attacker{
		IP: "203.0.113.7", Geo: testkit.Loopback,
	}))

	require.NoError(t, withMigrations(cfg,
		func(m *goose.Provider) error {
			_, err := m.DownTo(ctx, versionWithoutSources)
			return err
		},
	))
	require.NoError(t, applyMigrations(ctx, cfg, &logger))
	sources, err := pgStore.GeoSources(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{config.DBIP}, sources)
}

func TestLocationsStoredWithoutASourceAreThoseOfMaxMind(t *testing.T) {
	for location, sources := range map[string][]string{
		`NULL, NULL`:  {},
		`'', 0`:       {},
		`'SE', 0`:     {config.MaxMind},
		`'', 29518`:   {config.MaxMind},
		`'SE', 29518`: {config.MaxMind},
	} {
		t.Run(location, func(t *testing.T) {
			ctx := context.Background()
			cfg := emptyDatabaseConfig(t)
			require.NoError(t, withMigrations(cfg,
				func(m *goose.Provider) error {
					_, err := m.UpTo(ctx, versionWithoutSources)
					return err
				},
			))
			db, err := pgx.Connect(ctx, cfg.Database.DSN)
			require.NoError(t, err)
			defer func() { _ = db.Close(ctx) }()
			_, err = db.Exec(ctx, `
				INSERT INTO attackers (ip, country_code, asn)
				VALUES ('203.0.113.7', `+location+`)`)
			require.NoError(t, err)

			logger := zerolog.Nop()
			require.NoError(t, applyMigrations(ctx, cfg, &logger))
			pgStore, err := store.NewPgxStore(ctx, cfg.Database)
			require.NoError(t, err)
			defer pgStore.Close()
			stored, err := pgStore.GeoSources(ctx)
			require.NoError(t, err)
			assert.Equal(t, sources, stored)
		})
	}
}

func TestMigrationsCanBeRolledBackAndReapplied(t *testing.T) {
	cfg := emptyDatabaseConfig(t)

	require.NoError(t, withMigrations(cfg,
		func(m *goose.Provider) error {
			ctx := context.Background()
			applied, err := m.Up(ctx)
			require.NoError(t, err)
			require.Len(t, applied, len(m.ListSources()))

			reverted, err := m.DownTo(ctx, 0)
			require.NoError(t, err)
			assert.Len(t, reverted, len(applied))

			reapplied, err := m.Up(ctx)
			require.NoError(t, err)
			assert.Len(t, reapplied, len(applied))
			return nil
		},
	))
}
