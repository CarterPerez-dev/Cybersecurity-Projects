/*
©AngelaMos | 2026
server.go

Redis RESP protocol honeypot

Reads commands from Redis client connections and dispatches them to
the command handlers. CONFIG SET and SLAVEOF commands are flagged as
exploit attempts commonly used for cryptominer deployment and
unauthorized replication attacks. Every connection and command is
published to the event bus for analysis, except for a connection over
the rate limit of its address, which is closed without an event.

The server claims to have no password, so an attempt to log in fails.
The exception is AUTH with the user name default. A real server without
a password lets that user in with any.
*/

package redisd

import (
	"context"
	"errors"
	"strings"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/netutil"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	cmdAuth      = "AUTH"
	cmdHello     = "HELLO"
	cmdQuit      = "QUIT"
	cmdConfigSet = "CONFIG SET"
	cmdSlaveOf   = "SLAVEOF"
	cmdReplicaOf = "REPLICAOF"
	cmdModule    = "MODULE"

	defaultUser = "default"
)

type RedisService struct {
	cfg      *config.Config
	events   *event.Publisher
	logger   zerolog.Logger
	tracker  *session.Tracker
	limiter  *ratelimit.IPLimiter
	identity *identity
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) *RedisService {
	return &RedisService{
		cfg:      cfg,
		events:   events,
		logger:   logger.With().Str("service", "redis").Logger(),
		tracker:  tracker,
		limiter:  limiter,
		identity: newIdentity(cfg.Redis.ServerVersion),
	}
}

func (s *RedisService) Name() string { return "redis" }

func (s *RedisService) Start(ctx context.Context) error {
	return netutil.ListenAndServe(
		ctx, s.cfg.Addr(s.cfg.Redis.Port),
		netutil.Timeouts{
			Login: s.cfg.Timeouts.Login,
			Idle:  s.cfg.Timeouts.Idle,
		},
		s.logger, s.handleConnection,
	)
}

func (s *RedisService) handleConnection(
	ctx context.Context, conn *netutil.Conn,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceRedis,
		srcIP, srcPort, s.cfg.Redis.Port,
	)
	defer s.tracker.End(sess.ID)

	_ = s.events.Publish(ctx, event.New(sess, types.EventConnect, nil))
	defer func() {
		_ = s.events.Publish(
			ctx, event.New(sess, types.EventDisconnect, nil),
		)
	}()

	requests := newRequestReader(conn)
	replies := newReplyWriter(conn)
	keys := newKeyStore()

	for {
		args, err := readCommand(requests)
		if err != nil {
			var bad protocolError
			if errors.As(err, &bad) {
				replies.WriteError("ERR " + bad.Error())
				_ = replies.Flush()
			}
			return
		}
		conn.LoginDone()

		cmdName := handleCommand(replies, args, s.identity, keys)
		err = s.record(ctx, sess, cmdName, args)
		_ = replies.Flush()
		if err != nil || cmdName == cmdQuit {
			return
		}
	}
}

func (s *RedisService) record(
	ctx context.Context,
	sess *types.Session,
	cmdName string,
	args []string,
) error {
	data := map[string]string{
		"command": cmdName,
		"raw":     strings.Join(args, " "),
	}
	s.tracker.IncrCommandCount(sess.ID)
	err := s.events.Publish(
		ctx, event.New(sess, types.EventCommand, data),
	)

	if attempt, ok := submittedLogin(args); ok {
		kind := types.EventLoginFailed
		if attempt.granted {
			kind = types.EventLoginSuccess
		}

		s.tracker.SetLogin(
			sess.ID, attempt.granted, attempt.username, "",
		)
		err = errors.Join(err, s.events.Publish(ctx, event.New(
			sess, kind, map[string]string{
				"username":    attempt.username,
				"password":    attempt.password,
				"auth_method": "password",
			},
		)))
	}

	if tags := exploitTags(cmdName); tags != nil {
		err = errors.Join(err, s.events.Publish(
			ctx, event.New(sess, types.EventExploit, data, tags...),
		))
	}

	return err
}

type login struct {
	username string
	password string
	granted  bool
}

func submittedLogin(args []string) (attempt login, ok bool) {
	switch name := strings.ToUpper(args[0]); {
	case name == cmdAuth && len(args) == 2:
		return login{defaultUser, args[1], false}, true
	case name == cmdAuth && len(args) == 3:
		return login{args[1], args[2], args[1] == defaultUser}, true
	case name == cmdHello && len(args) > 4 &&
		strings.EqualFold(args[2], cmdAuth):
		return login{args[3], args[4], false}, true
	default:
		return login{}, false
	}
}

func exploitTags(cmdName string) []string {
	const tag = "redis-exploit"

	switch cmdName {
	case cmdConfigSet:
		return []string{tag, "redis-rce", "mitre:T1059"}
	case cmdSlaveOf, cmdReplicaOf:
		return []string{tag, "unauthorized-replication", "mitre:T1021"}
	case cmdModule:
		return []string{tag, "module-load", "mitre:T1059"}
	default:
		return nil
	}
}
