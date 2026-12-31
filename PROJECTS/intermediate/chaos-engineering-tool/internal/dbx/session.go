/*
©AngelaMos | 2026
session.go

Logs in as the role under test, for one question or to keep the session

Try() makes a new connection each time, because a database checks the password
only at the login. Hold() takes a connection out of its pool for good, because
database/sql would replace a closed one there with a new login and say nothing.
A session that stops answering counts as terminated only while the admin
connection still works, and Query() checks that again on every call.

Key exports:
  Session - A login that is kept, which Hold() returns
  Try, Query - Ask with a new login, or ask the session that is kept

Connects to:
  dbx.go - Client has the address and the admin connection
  answer.go - classify() says what the database answered
  tier.go - asks with both of them for the probes
*/

package dbx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	errHoldFailed = "khaos could not establish the session it needs to hold across the fault: %w"

	detailAlreadyLost = "this session is still closed, and khaos's administrative connection still reaches the engine: %s"
)

func (c *Client) Try(ctx context.Context, cred Credential) Result {
	pool, err := sql.Open(
		c.config.Engine.driver(),
		dsn(c.config.Engine, c.config.Address, c.config.Database, cred),
	)
	if err != nil {
		return Result{
			Answer: Misconfigured,
			Detail: fmt.Sprintf(detailKhaosFault, err),
			Err:    err,
		}
	}
	defer func() { _ = pool.Close() }()

	pool.SetMaxIdleConns(0)

	ctx, cancel := context.WithTimeout(ctx, dialTimeout+queryTimeout)
	defer cancel()

	var one int

	return classify(
		c.config.Engine,
		pool.QueryRowContext(ctx, probeQuery).Scan(&one),
	)
}

type Session struct {
	client *Client
	pool   *sql.DB
	conn   *sql.Conn
	cred   Credential

	openedAt time.Time
	lost     bool
	lostWhy  string
}

func (c *Client) Hold(
	ctx context.Context,
	cred Credential,
) (*Session, error) {
	pool, err := sql.Open(
		c.config.Engine.driver(),
		dsn(c.config.Engine, c.config.Address, c.config.Database, cred),
	)
	if err != nil {
		return nil, fmt.Errorf(errHoldFailed, err)
	}

	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout+queryTimeout)
	defer cancel()

	conn, err := pool.Conn(dialCtx)
	if err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf(errHoldFailed, err)
	}

	var one int
	if err := conn.QueryRowContext(
		dialCtx,
		probeQuery,
	).Scan(&one); err != nil {
		_ = conn.Close()
		_ = pool.Close()

		return nil, fmt.Errorf(errHoldFailed, err)
	}

	return &Session{
		client:   c,
		pool:     pool,
		conn:     conn,
		cred:     cred,
		openedAt: time.Now().UTC(),
	}, nil
}

func (s *Session) Credential() Credential {
	return s.cred
}

func (s *Session) OpenedAt() time.Time {
	return s.openedAt
}

func (s *Session) Query(ctx context.Context) Result {
	if s.lost {
		return s.confirmStillLost(ctx)
	}

	queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var one int

	err := s.conn.QueryRowContext(queryCtx, probeQuery).Scan(&one)
	result := classify(s.client.config.Engine, err)

	if result.Decided() || s.conn.PingContext(queryCtx) == nil {
		return result
	}

	if pingErr := s.client.Ping(ctx); pingErr != nil {
		return result
	}

	terminated := Result{
		Answer: Terminated,
		Detail: fmt.Sprintf(detailTerminated, err),
		Err:    err,
	}
	s.markLost(terminated.Detail)

	return terminated
}

func (s *Session) confirmStillLost(ctx context.Context) Result {
	if err := s.client.Ping(ctx); err != nil {
		return transport(err)
	}

	return Result{
		Answer: Terminated,
		Detail: fmt.Sprintf(detailAlreadyLost, s.lostWhy),
	}
}

func (s *Session) markLost(why string) {
	s.lost = true
	s.lostWhy = why
}

func (s *Session) Close() error {
	connErr := s.conn.Close()
	poolErr := s.pool.Close()
	if errors.Is(connErr, sql.ErrConnDone) {
		connErr = nil
	}
	return errors.Join(connErr, poolErr)
}
