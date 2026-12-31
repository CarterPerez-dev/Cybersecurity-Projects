/*
©AngelaMos | 2026
server.go

MySQL honeypot service accepting database client connections

Emulates a MySQL 5.7 server using the raw wire protocol. Accepts
all authentication attempts, logs credentials and queries, and
returns realistic responses to common SQL commands. Automated tools
targeting exposed MySQL instances will interact long enough for
the honeypot to capture their full attack sequence. A connection
over the rate limit of its address is closed without an event.
*/

package mysqld

import (
	"context"
	"sync/atomic"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/netutil"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type MySQLService struct {
	cfg     *config.Config
	events  *event.Publisher
	logger  zerolog.Logger
	tracker *session.Tracker
	limiter *ratelimit.IPLimiter
	connID  atomic.Uint32
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) *MySQLService {
	return &MySQLService{
		cfg:     cfg,
		events:  events,
		logger:  logger.With().Str("service", serviceName).Logger(),
		tracker: tracker,
		limiter: limiter,
	}
}

func (s *MySQLService) Name() string { return serviceName }

func (s *MySQLService) Start(
	ctx context.Context,
) error {
	return netutil.ListenAndServe(
		ctx, s.cfg.Addr(s.cfg.MySQL.Port),
		netutil.Timeouts{
			Login: s.cfg.Timeouts.Login,
			Idle:  s.cfg.Timeouts.Idle,
		},
		s.logger, s.handleConnection,
	)
}

func (s *MySQLService) handleConnection(
	ctx context.Context, conn *netutil.Conn,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceMySQL,
		srcIP, srcPort, s.cfg.MySQL.Port,
	)
	defer s.tracker.End(sess.ID)

	_ = s.events.Publish(ctx, event.New(sess, types.EventConnect, nil))
	defer func() {
		_ = s.events.Publish(
			ctx, event.New(sess, types.EventDisconnect, nil),
		)
	}()

	salt := newSalt()
	greeting := buildGreeting(
		s.cfg.MySQL.ServerVersion, s.connID.Add(1), salt,
	)
	_ = writePacket(conn, 0, greeting)

	seq, authData, err := readPacket(conn)
	if err != nil {
		return
	}
	conn.LoginDone()

	login := parseLogin(authData)
	s.tracker.SetLogin(sess.ID, true, login.username, "")
	_ = s.events.Publish(ctx, event.New(
		sess, types.EventLoginSuccess, login.captured(salt),
	))

	_ = writePacket(conn, seq+1, okPacket())

	known := knownValues(
		s.cfg.MySQL.ServerVersion, s.cfg.SSH.Hostname,
		login.username+"@"+srcIP,
	)
	for {
		seq, data, err := readPacket(conn)
		if err != nil || len(data) == 0 || data[0] == comQuit {
			return
		}

		err = s.record(ctx, sess, data)
		_ = answer(conn, seq, data, known)
		if err != nil {
			return
		}
	}
}

func (s *MySQLService) record(
	ctx context.Context, sess *types.Session, data []byte,
) error {
	query := string(data[1:])

	switch data[0] {
	case comInitDB:
		query = "USE " + query
	case comQuery:
	default:
		return nil
	}

	s.tracker.IncrCommandCount(sess.ID)
	return s.events.Publish(ctx, event.New(
		sess, types.EventCommand, map[string]string{"query": query},
	))
}
