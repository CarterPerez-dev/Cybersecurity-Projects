/*
©AngelaMos | 2026
migrate_test.go
*/

package cli

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
)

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
