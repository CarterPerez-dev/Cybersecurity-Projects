/*
©AngelaMos | 2026
outage_test.go

Tests for what counts as an outage, and for writes that are repeated

Nothing here needs a PostgreSQL. The last test knocks on a port where nobody
listens, and on one that takes the connection and never says a word.

Tests:
  An outage is told from a mistake, by the kind of error or its SQLSTATE
  A write is repeated as long as the server is away, and no longer
  A try without an answer gets twice the time, one that fails at once does not
  A server that is gone or hangs is an outage before anybody loses patience

Connects to:
  outage.go - the code under test
  pgx.go - NewPgxStore() asks for the connection in the last test
  constants.go - has the time of the first try and the pause in between
*/

package outage_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/outage"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/internal/testkit"
)

func TestAnOutageIsToldFromAMistakeInAQuery(t *testing.T) {
	for name, tt := range map[string]struct {
		err      error
		isOutage bool
	}{
		"the deadline passed":        {context.DeadlineExceeded, true},
		"no connection":              {&pgconn.ConnectError{}, true},
		"the network failed":         {&net.OpError{Err: errors.New("reset")}, true},
		"the connection broke":       {io.ErrUnexpectedEOF, true},
		"the connection was closed":  {pgconn.ErrConnClosed, true},
		"the server is full":         {&pgconn.PgError{Code: "53300"}, true},
		"the disk is full":           {&pgconn.PgError{Code: "53100"}, true},
		"the disk fails":             {&pgconn.PgError{Code: "58030"}, true},
		"the server only reads":      {&pgconn.PgError{Code: "25006"}, true},
		"the server gave up":         {&pgconn.PgError{Code: "25P03"}, true},
		"the server lost its client": {&pgconn.PgError{Code: "08006"}, true},
		"the server shuts down":      {&pgconn.PgError{Code: "57P01"}, true},
		"the server crashed":         {&pgconn.PgError{Code: "57P02"}, true},
		"the server starts":          {&pgconn.PgError{Code: "57P03"}, true},
		"a file cannot be read":      {&fs.PathError{Err: syscall.EISDIR}, false},
		"a query is wrong":           {&pgconn.PgError{Code: "42601"}, false},
		"a query was cancelled":      {&pgconn.PgError{Code: "57014"}, false},
		"the client left":            {context.Canceled, false},
		"nothing was found":          {pgx.ErrNoRows, false},
	} {
		assert.Equal(
			t, tt.isOutage, outage.Explains(fmt.Errorf("asking: %w", tt.err)),
			name,
		)
	}
}

func TestAWriteIsRepeatedOnlyWhileTheServerIsAway(t *testing.T) {
	away, wrong := io.ErrUnexpectedEOF, errors.New("no such column")
	for name, tt := range map[string]struct {
		answers []error
		waits   int
	}{
		"it is there":              {[]error{nil}, 0},
		"it comes back":            {[]error{away, away, away, nil}, 1},
		"the write is wrong":       {[]error{wrong}, 0},
		"it is wrong after a wait": {[]error{away, wrong}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				asked, waits := 0, 0
				err := outage.Outlast(t.Context(), func(context.Context) error {
					asked++
					return tt.answers[asked-1]
				}, func(error) { waits++ })

				assert.Equal(t, tt.answers[len(tt.answers)-1], err)
				assert.Len(t, tt.answers, asked)
				assert.Equal(t, tt.waits, waits)
			})
		})
	}
}

func TestAWriteWithoutAnAnswerGetsTwiceTheTimeTheNextTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, asked := time.Now(), 0
		err := outage.Outlast(t.Context(), func(ctx context.Context) error {
			asked++
			if asked < 3 {
				<-ctx.Done()
			}
			return ctx.Err()
		}, func(error) {})

		require.NoError(t, err)
		assert.Equal(t, 3, asked)
		assert.Equal(t,
			(1+2)*config.DefaultDBTimeout+2*config.DefaultDBRetryInterval,
			time.Since(started),
		)
	})
}

func TestAWriteThatFailsAtOnceGetsNoMoreTimeTheNextTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var limits []time.Duration
		err := outage.Outlast(t.Context(), func(ctx context.Context) error {
			deadline, _ := ctx.Deadline()
			limits = append(limits, time.Until(deadline))
			if len(limits) < 4 {
				return io.ErrUnexpectedEOF
			}
			return nil
		}, func(error) {})

		require.NoError(t, err)
		assert.Equal(t, slices.Repeat(
			[]time.Duration{config.DefaultDBTimeout}, 4,
		), limits)
	})
}

func TestAServerThatIsAwayOrHangsIsAnOutage(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })

	for name, address := range map[string]string{
		"away":  fmt.Sprintf("127.0.0.1:%d", testkit.FreePort(t)),
		"hangs": silent.Addr().String(),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Default().Database
			cfg.DSN = "postgres://hive@" + address + "/hive"
			cfg.PoolMin = 0
			ctx, cancel := context.WithTimeout(
				context.Background(), 10*testkit.Tick,
			)
			defer cancel()

			started := time.Now()
			_, err := store.NewPgxStore(ctx, cfg)
			assert.True(t, outage.Explains(err), "%v", err)
			assert.Less(t, time.Since(started), testkit.Timeout)
		})
	}
}
