/*
©AngelaMos | 2026
server.go

SMB honeypot service handling NetBIOS negotiate requests

Listens for SMB connections, reads the initial negotiate request,
detects SMB1 versus SMB2, sends a valid negotiate response, and
closes the connection. This negotiate-only approach is sufficient
for logging scanning activity targeting port 445 without the
complexity of full SMB session setup. Nobody ever logs in, so the
login limit applies to the whole connection.
*/

package smbd

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/netutil"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const negotiateTimeout = 10 * time.Second

type SMBService struct {
	cfg     *config.Config
	events  *event.Publisher
	logger  zerolog.Logger
	tracker *session.Tracker
	limiter *ratelimit.IPLimiter
	guid    uuid.UUID
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) *SMBService {
	return &SMBService{
		cfg:     cfg,
		events:  events,
		logger:  logger.With().Str("service", "smb").Logger(),
		tracker: tracker,
		limiter: limiter,
		guid:    uuid.New(),
	}
}

func (s *SMBService) Name() string { return "smb" }

func (s *SMBService) Start(
	ctx context.Context,
) error {
	return netutil.ListenAndServe(
		ctx, s.cfg.Addr(s.cfg.SMB.Port),
		netutil.Timeouts{
			Login: min(s.cfg.Timeouts.Login, negotiateTimeout),
		},
		s.logger, s.handleConnection,
	)
}

func (s *SMBService) handleConnection(
	ctx context.Context, conn *netutil.Conn,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceSMB,
		srcIP, srcPort, s.cfg.SMB.Port,
	)
	defer s.tracker.End(sess.ID)

	_ = s.events.Publish(ctx, event.New(sess, types.EventConnect, nil))

	data, err := readNBFrame(conn)
	if err != nil {
		return
	}

	version := detectVersion(data)
	if version == 0 {
		return
	}

	_ = s.events.Publish(ctx, event.New(
		sess, types.EventScan, map[string]any{
			"smb_version": version,
			"dialects":    dialectNames(offeredDialects(data)),
		},
		"smb-negotiate", "mitre:T1595",
	))

	resp := buildNegotiateResponse(version, data, s.guid)
	_ = writeNBFrame(conn, resp)
}
