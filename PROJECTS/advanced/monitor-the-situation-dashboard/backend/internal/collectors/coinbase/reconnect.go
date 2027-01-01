/*
©AngelaMos | 2026
reconnect.go

Dials again whenever the connection to Coinbase fails

The wait between two attempts grows from about a second to about a minute. It
starts over after a connection that lasted for a minute or more. The loop ends
with the context, when the handler returns nil, or with an error that was
wrapped by PermanentReconnectError.

Key exports:
  Reconnect - Dials, runs the handler and waits, again and again
  ReconnectConfig - The first and the longest wait
  ConnHandler - Function that uses a connection until it fails

Connects to:
  collector.go - runs it with handleConn
  client.go - the Dialer opens the connections, Reconnect closes them
*/

package coinbase

import (
	"context"
	"errors"
	"time"

	"github.com/cenkalti/backoff/v4"
)

const (
	defaultReconnectInitial = time.Second
	defaultReconnectMax     = 60 * time.Second
)

type ReconnectConfig struct {
	InitialInterval time.Duration
	MaxInterval     time.Duration
}

type ConnHandler func(ctx context.Context, conn *Conn) error

func PermanentReconnectError(err error) error {
	return backoff.Permanent(err)
}

func Reconnect(
	ctx context.Context,
	d Dialer,
	cfg ReconnectConfig,
	handler ConnHandler,
) error {
	if cfg.InitialInterval <= 0 {
		cfg.InitialInterval = defaultReconnectInitial
	}
	if cfg.MaxInterval <= 0 {
		cfg.MaxInterval = defaultReconnectMax
	}

	bo := backoff.NewExponentialBackOff()
	bo.InitialInterval = cfg.InitialInterval
	bo.MaxInterval = cfg.MaxInterval
	bo.MaxElapsedTime = 0

	op := func() error {
		if ctx.Err() != nil {
			return backoff.Permanent(ctx.Err())
		}
		conn, err := d.Dial(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return backoff.Permanent(ctx.Err())
			}
			return err
		}
		connectedAt := time.Now()
		hErr := handler(ctx, conn)
		_ = conn.Close()
		if time.Since(connectedAt) >= cfg.MaxInterval {
			bo.Reset()
		}
		if hErr == nil {
			return nil
		}
		var perm *backoff.PermanentError
		if errors.As(hErr, &perm) {
			return hErr
		}
		if ctx.Err() != nil {
			return backoff.Permanent(ctx.Err())
		}
		return hErr
	}

	return backoff.Retry(op, backoff.WithContext(bo, ctx))
}
