/*
©AngelaMos | 2026
terminate_test.go

Tests for ending the sessions of a role on MySQL and MariaDB

sessionsOfARole stands in for the driver. It lists three sessions, and answers
each KILL with the error that the test has set for it.

Tests:
  A session that ended by itself is no failure, and is not counted
  One that the database refuses to end is a failure, and the others still end

Connects to:
  dbx.go - has Terminate(), the code under test
*/

package dbx

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/go-sql-driver/mysql"
)

const numberNotTheOwner = 1095

type sessionsOfARole struct {
	ids     []int64
	answers map[int64]error
	killed  []int64
}

func (s *sessionsOfARole) Connect(context.Context) (driver.Conn, error) {
	return s, nil
}

func (s *sessionsOfARole) Driver() driver.Driver { return nil }

func (s *sessionsOfARole) Close() error { return nil }

func (s *sessionsOfARole) Begin() (driver.Tx, error) {
	return nil, driver.ErrSkip
}

func (s *sessionsOfARole) Prepare(string) (driver.Stmt, error) {
	return nil, driver.ErrSkip
}

func (s *sessionsOfARole) QueryContext(
	context.Context, string, []driver.NamedValue,
) (driver.Rows, error) {
	return &listed{ids: s.ids}, nil
}

func (s *sessionsOfARole) ExecContext(
	_ context.Context, statement string, _ []driver.NamedValue,
) (driver.Result, error) {
	var id int64
	if _, err := fmt.Sscanf(statement, killMySQL, &id); err != nil {
		return nil, err
	}
	if err := s.answers[id]; err != nil {
		return nil, err
	}
	s.killed = append(s.killed, id)

	return driver.ResultNoRows, nil
}

type listed struct{ ids []int64 }

func (l *listed) Columns() []string { return []string{"id"} }

func (l *listed) Close() error { return nil }

func (l *listed) Next(row []driver.Value) error {
	if len(l.ids) == 0 {
		return io.EOF
	}
	row[0], l.ids = l.ids[0], l.ids[1:]

	return nil
}

func TestASessionThatEndsBeforeItsTurnIsNoFailure(t *testing.T) {
	ended := &mysql.MySQLError{Number: 1094, Message: "Unknown thread id: 2"}
	refused := &mysql.MySQLError{
		Number: numberNotTheOwner, Message: "You are not owner of thread 2",
	}

	for name, each := range map[string]struct {
		answers map[int64]error
		killed  []int64
		failure error
	}{
		"every session is still there": {killed: []int64{1, 2, 3}},
		"one has ended by itself": {
			answers: map[int64]error{2: ended}, killed: []int64{1, 3},
		},
		"all of them have": {
			answers: map[int64]error{1: ended, 2: ended, 3: ended},
		},
		"the engine will not end one": {
			answers: map[int64]error{2: refused},
			killed:  []int64{1, 3},
			failure: refused,
		},
	} {
		for _, engine := range []Engine{MySQL, MariaDB} {
			t.Run(fmt.Sprintf("%s on %s", name, engine), func(t *testing.T) {
				sessions := &sessionsOfARole{
					ids: []int64{1, 2, 3}, answers: each.answers,
				}
				client := &Client{
					config: Config{Engine: engine}, admin: sql.OpenDB(sessions),
				}
				defer func() { _ = client.Close() }()

				killed, err := client.Terminate(t.Context(), MintedRole())
				if !errors.Is(err, each.failure) {
					t.Errorf("err = %v, want %v", err, each.failure)
				}
				if killed != len(each.killed) {
					t.Errorf("killed = %d, want %d", killed, len(each.killed))
				}
				if !slices.Equal(sessions.killed, each.killed) {
					t.Errorf(
						"sessions ended: %v, want %v",
						sessions.killed, each.killed,
					)
				}
			})
		}
	}
}
