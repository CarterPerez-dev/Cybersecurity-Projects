/*
©AngelaMos | 2026
server.go

FTP honeypot service accepting file transfer client connections

Emulates a ProFTPD 1.3.8b server with accept-all authentication.
Logs every credential attempt, command, and uploaded file to the
event bus. Passive mode data channels are opened on demand for
directory listings and upload capture. A connection over the rate
limit of its address is closed without an event.
*/

package ftpd

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/netutil"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type FTPService struct {
	cfg       *config.Config
	events    *event.Publisher
	logger    zerolog.Logger
	tracker   *session.Tracker
	limiter   *ratelimit.IPLimiter
	passiveIP net.IP
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) *FTPService {
	s := &FTPService{
		cfg:       cfg,
		events:    events,
		logger:    logger.With().Str("service", "ftp").Logger(),
		tracker:   tracker,
		limiter:   limiter,
		passiveIP: net.ParseIP(cfg.FTP.PassiveIP).To4(),
	}
	if cfg.FTP.PassiveIP != "" && s.passiveIP == nil {
		s.logger.Error().
			Str("passive_ip", cfg.FTP.PassiveIP).
			Msg("not an IPv4 address, PASV will name the local one")
	}
	return s
}

func (s *FTPService) Name() string { return "ftp" }

func (s *FTPService) Start(
	ctx context.Context,
) error {
	return netutil.ListenAndServe(
		ctx, s.cfg.Addr(s.cfg.FTP.Port),
		netutil.Timeouts{
			Login: s.cfg.Timeouts.Login,
			Idle:  s.cfg.Timeouts.Idle,
		},
		s.logger, s.handleConnection,
	)
}

func (s *FTPService) handleConnection(
	ctx context.Context, conn *netutil.Conn,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceFTP,
		srcIP, srcPort, s.cfg.FTP.Port,
	)
	defer s.tracker.End(sess.ID)

	_ = s.events.Publish(ctx, event.New(sess, types.EventConnect, nil))
	defer func() {
		_ = s.events.Publish(
			ctx, event.New(sess, types.EventDisconnect, nil),
		)
	}()

	fc := s.newConn(conn)
	defer fc.closePassive()

	fmt.Fprintf(
		fc.ctrl, "%s\r\n", s.cfg.FTP.Banner,
	)

	for {
		cmd, arg, err := fc.readLine()
		if err != nil {
			return
		}

		result := fc.dispatch(ctx, cmd, arg)
		if result.loggedIn {
			conn.LoginDone()
		}
		if s.record(ctx, sess, fc.username, result) != nil ||
			result.quit {
			return
		}
	}
}

func (s *FTPService) record(
	ctx context.Context,
	sess *types.Session,
	username string,
	result cmdResult,
) error {
	s.tracker.IncrCommandCount(sess.ID)
	err := s.events.Publish(ctx, event.New(
		sess, types.EventCommand, map[string]string{
			"command": result.cmd,
			"arg":     result.arg,
		},
	))

	if result.loggedIn {
		s.tracker.SetLogin(sess.ID, true, username, "")
		err = errors.Join(err, s.events.Publish(ctx, event.New(
			sess, types.EventLoginSuccess, map[string]string{
				"username":    username,
				"password":    result.arg,
				"auth_method": "password",
			},
		)))
	}

	if result.upload != nil {
		err = errors.Join(err, s.events.Publish(
			ctx, uploadEvent(sess, result.arg, result.upload),
		))
	}

	return err
}
