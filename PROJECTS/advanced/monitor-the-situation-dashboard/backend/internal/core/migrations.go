/*
©AngelaMos | 2026
migrations.go

Brings the database to the current schema

RunMigrations applies the migrations that the table goose_db_version does not
have yet, and logs each of them. A current database stays as it is.

Connects to:
  embed.go - has the SQL files
  main.go - runs it at every start, before anything else uses the database
  testdb.go - creates the tables for the tests with it
*/

package core

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"github.com/pressly/goose/v3"

	"github.com/carterperez-dev/monitor-the-situation/backend/migrations"
)

func RunMigrations(
	ctx context.Context,
	db *sql.DB,
	logger *slog.Logger,
) error {
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		db,
		migrations.FS,
	)
	if err != nil {
		return fmt.Errorf("load migrations: %w", err)
	}
	applied, err := provider.Up(ctx)
	if err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	for _, m := range applied {
		logger.Info("migration applied", "file", m.Source.Path)
	}
	return nil
}
