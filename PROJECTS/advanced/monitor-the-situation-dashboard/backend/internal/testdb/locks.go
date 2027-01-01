/*
©AngelaMos | 2026
locks.go

Makes Postgres wait in the middle of a change, for tests of what overlaps

Key exports:
  HoldLock - Takes the locks of a statement, and returns what gives them back
  RequireWaiting - Returns as soon as that many statements wait for a lock

Connects to:
  service_test.go (auth), handler_test.go (alerts) - hold up requests with them
*/

package testdb

import (
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
)

const (
	lockTimeout  = 10 * time.Second
	lockInterval = 5 * time.Millisecond
)

func HoldLock(t *testing.T, db *sqlx.DB, query string) (release func()) {
	t.Helper()
	holder, err := db.Beginx()
	require.NoError(t, err)
	release = func() { _ = holder.Rollback() }
	t.Cleanup(release)
	_, err = holder.Exec(query)
	require.NoError(t, err)
	return release
}

func RequireWaiting(t *testing.T, db *sqlx.DB, statements int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		return db.Get(&waiting, `
			SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database()
			   AND wait_event_type = 'Lock'`) == nil && waiting == statements
	}, lockTimeout, lockInterval)
}
