// ©AngelaMos | 2026
// migrations.go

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
