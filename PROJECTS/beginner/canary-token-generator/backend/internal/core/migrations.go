/*
©AngelaMos | 2026
migrations.go

Brings the database to the newest version of the schema

The SQL files in migrations/ are built into the binary, and goose keeps a table
of those it has run. Its settings are global variables, so a mutex lets only one
caller in at a time.

Connects to:
  main.go (canary) - calls RunMigrations() at every start
  postgres.go - calls it for every test database
  migrations_test.go - goes back to an old version and calls it again
*/

package core

import (
	"database/sql"
	"embed"
	"fmt"
	"sync"

	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var gooseMu sync.Mutex

func RunMigrations(db *sql.DB) error {
	gooseMu.Lock()
	defer gooseMu.Unlock()

	goose.SetBaseFS(migrationsFS)

	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("goose set dialect: %w", err)
	}
	if err := goose.Up(db, "migrations"); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	return nil
}
