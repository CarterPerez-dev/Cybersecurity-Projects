/*
©AngelaMos | 2026
outage.go

What to do while PostgreSQL is away

Explains tells an outage of the server from a mistake in a query. It is
one when nobody answers, when the caller's deadline passes, and when the
server says that it cannot take anything now, such as with a full disk.
Outlast is for writes that nobody waits for: it repeats one until the
server takes it, so what happens during an outage is stored late and
not lost. A try that runs out of time gives the next one twice as much,
or a slow line would never let a large record through. A write can
arrive although its answer does not, so it has to do nothing the second
time.
*/

package outage

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	connectionException   = "08"
	insufficientResources = "53"
	readOnlyTransaction   = "25006"
	abandonedTransaction  = "25P03"
	adminShutdown         = "57P01"
	crashShutdown         = "57P02"
	cannotConnectNow      = "57P03"
	diskFailure           = "58030"
)

var (
	classesOfAnOutage = []string{
		connectionException, insufficientResources,
	}
	statesOfAnOutage = []string{
		readOnlyTransaction, abandonedTransaction, adminShutdown,
		crashShutdown, cannotConnectNow, diskFailure,
	}
)

func Explains(err error) bool {
	var answer *pgconn.PgError
	if errors.As(err, &answer) {
		return slices.Contains(statesOfAnOutage, answer.Code) ||
			slices.ContainsFunc(classesOfAnOutage, func(class string) bool {
				return strings.HasPrefix(answer.Code, class)
			})
	}

	var refused *pgconn.ConnectError
	var network *net.OpError
	return errors.As(err, &refused) || errors.As(err, &network) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, pgconn.ErrConnClosed) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}

func Outlast(
	ctx context.Context,
	write func(ctx context.Context) error,
	isWaiting func(error),
) error {
	limit := config.DefaultDBTimeout
	attempt := func() error {
		limited, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		err := write(limited)
		if limited.Err() != nil {
			limit *= 2
		}
		return err
	}

	err := attempt()
	if !Explains(err) {
		return err
	}

	isWaiting(err)
	for Explains(err) {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(config.DefaultDBRetryInterval):
			err = attempt()
		}
	}
	return err
}
