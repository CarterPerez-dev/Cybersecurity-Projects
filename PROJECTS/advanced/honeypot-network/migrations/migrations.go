/*
©AngelaMos | 2026
migrations.go

PostgreSQL schema migrations compiled into the hive binary

Embedding keeps the schema together with the code that depends on it,
so serve and migrate work from any directory and in an image that
holds nothing but the binary. The lock lets several sensors that share
a database start at the same time.
*/

package migrations

import (
	"database/sql"
	"embed"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

const (
	lockRetrySeconds  = 1
	lockRetryAttempts = 300
)

//go:embed *.sql
var files embed.FS

func NewProvider(db *sql.DB) (*goose.Provider, error) {
	locker, err := lock.NewPostgresSessionLocker(
		lock.WithLockTimeout(lockRetrySeconds, lockRetryAttempts),
	)
	if err != nil {
		return nil, err
	}

	return goose.NewProvider(
		goose.DialectPostgres, db, files,
		goose.WithSessionLocker(locker),
	)
}
