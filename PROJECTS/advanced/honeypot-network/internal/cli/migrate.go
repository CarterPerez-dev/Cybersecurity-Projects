/*
©AngelaMos | 2026
migrate.go

Database migration subcommands using goose

Provides up, down, and status subcommands to manage the PostgreSQL
schema lifecycle. The migrations are part of the binary, and serve
applies pending ones through the same path before it starts.
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/migrations"
)

func newMigrateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Run database migrations",
	}

	cmd.AddCommand(
		newMigrationCmd(
			"up", "Apply all pending migrations", printUp,
		),
		newMigrationCmd(
			"down", "Roll back the last migration", printDown,
		),
		newMigrationCmd(
			"status", "Show migration status", printStatus,
		),
	)

	return cmd
}

func newMigrationCmd(
	use, short string,
	run func(ctx context.Context, m *goose.Provider) error,
) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			return withMigrations(cfg, func(m *goose.Provider) error {
				return run(cmd.Context(), m)
			})
		},
	}
}

func printUp(ctx context.Context, m *goose.Provider) error {
	applied, err := m.Up(ctx)
	if err != nil {
		return err
	}
	for _, migration := range applied {
		fmt.Println(migration)
	}
	if len(applied) == 0 {
		fmt.Println("no pending migrations")
	}
	return nil
}

func printDown(ctx context.Context, m *goose.Provider) error {
	reverted, err := m.Down(ctx)
	if errors.Is(err, goose.ErrNoNextVersion) {
		fmt.Println("no migration to roll back")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Println(reverted)
	return nil
}

func printStatus(ctx context.Context, m *goose.Provider) error {
	status, err := m.Status(ctx)
	if err != nil {
		return err
	}
	for _, migration := range status {
		applied := "pending"
		if migration.State == goose.StateApplied {
			applied = migration.AppliedAt.Format(time.DateTime)
		}
		fmt.Printf("%-19s  %s\n", applied, migration.Source.Path)
	}
	return nil
}

func applyMigrations(
	ctx context.Context, cfg *config.Config, logger *zerolog.Logger,
) error {
	return withMigrations(cfg, func(m *goose.Provider) error {
		applied, err := m.Up(ctx)
		for _, migration := range applied {
			logger.Info().
				Str("migration", migration.Source.Path).
				Dur("took", migration.Duration).
				Msg("migration applied")
		}
		return err
	})
}

func withMigrations(
	cfg *config.Config, fn func(m *goose.Provider) error,
) error {
	connection, err := pgx.ParseConfig(cfg.Database.DSN)
	if err != nil {
		return fmt.Errorf("parsing dsn: %w", err)
	}
	connection.ConnectTimeout = cfg.Database.ConnTimeout

	db := stdlib.OpenDB(*connection)
	defer func() { _ = db.Close() }()

	provider, err := migrations.NewProvider(db)
	if err != nil {
		return fmt.Errorf("loading migrations: %w", err)
	}

	return fn(provider)
}
