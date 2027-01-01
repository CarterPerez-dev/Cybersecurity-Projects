/*
©AngelaMos | 2026
service.go

Stores hits and decides which of them send an alert

Record detaches from the request, so a client that hangs up is still recorded.
The first hit from a network opens a window for the token, and repeats inside it
are stored as deduped. If Redis fails, every hit counts as the first. If an
alert gets lost, DeliveryFailed cuts the window to 30 seconds.

If Postgres does not answer, the alert goes out at once and the event is stored
later. RecordLater is for a hit whose token could not even be looked up. Such a
hit keeps the time at which it came, but its alert has to wait as well. An event
that can never be stored, because of one of its values, is only counted.

Key exports:
  Service, NewService, ServiceConfig - The service, and what it needs
  Service.Record, Service.RecordLater - Take a hit
  Service.RunRetentionLoop - Prunes the events of every token on a timer

Connects to:
  handler.go (token), handler.go (mysql) - report hits, through main.go (canary)
  contract.go - has the interfaces for storage, hit counter and alerts
  service.go (notify) - sends the alerts and calls DeliveryFailed()
  spool.go - keeps an event until Postgres takes it
  redis.go (core) - its client gives up early enough to store the event as well
  clientip.go - Network() puts a whole IPv6 /64 into one window
*/

package event

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/geoip"
)

const (
	dedupKeyPrefix    = "dedup:trigger:"
	dedupActivePrefix = "dedup:active:"
	undeliveredTTL    = 30 * time.Second
	recordTimeout     = 5 * time.Second
)

var claimWindow = redis.NewScript(`
if redis.call('SET', KEYS[1], 1, 'NX', 'PX', ARGV[1]) then
	return 1
end
redis.call('INCR', KEYS[1])
redis.call('SADD', KEYS[2], ARGV[2])
redis.call('PEXPIRE', KEYS[2], ARGV[1])
return 0
`)

type Service struct {
	repo     Store
	spool    *core.Spool
	tokens   TokenIncrementer
	rdb      *redis.Client
	notifier Notifier
	geo      geoip.Lookuper
	dedupTTL time.Duration
	logger   *slog.Logger
}

type ServiceConfig struct {
	DedupTTL time.Duration
	Logger   *slog.Logger
	GeoIP    geoip.Lookuper
	Spool    *core.Spool
}

func NewService(
	repo Store,
	tokens TokenIncrementer,
	rdb *redis.Client,
	notifier Notifier,
	cfg ServiceConfig,
) *Service {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Spool == nil {
		cfg.Spool = core.NewSpool(cfg.Logger)
	}
	return &Service{
		repo:     repo,
		spool:    cfg.Spool,
		tokens:   tokens,
		rdb:      rdb,
		notifier: notifier,
		geo:      cfg.GeoIP,
		dedupTTL: cfg.DedupTTL,
		logger:   cfg.Logger,
	}
}

func DedupKey(tokenID, sourceIP string) string {
	return dedupKeyPrefix + tokenID + ":" + clientip.Network(sourceIP)
}

func (s *Service) Record(
	ctx context.Context,
	info NotifyInfo,
	evt *Event,
) error {
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		recordTimeout,
	)
	defer cancel()
	s.prepare(ctx, info, evt)
	refusal := s.spool.Write(ctx, core.Write{
		TokenID:  evt.TokenID,
		SourceIP: evt.SourceIP,
		What:     describeHit(evt.TriggeredAt),
		Do:       s.insertionOf(*evt),
	})
	s.alert(info, evt, refusal)
	return refusal
}

func (s *Service) RecordLater(
	tokenID, sourceIP string,
	at time.Time,
	find FindHit,
) {
	var insert func(ctx context.Context) error
	s.spool.Keep(core.Write{
		TokenID:  tokenID,
		SourceIP: sourceIP,
		What:     describeHit(at),
		Do: func(ctx context.Context) error {
			if insert != nil {
				return insert(ctx)
			}
			info, evt, err := find(ctx)
			if err != nil || evt == nil {
				return err
			}
			evt.TriggeredAt = at
			s.prepare(ctx, info, evt)
			insert = s.insertionOf(*evt)
			err = insert(ctx)
			s.alert(info, evt, err)
			return err
		},
	})
}

func (s *Service) prepare(ctx context.Context, info NotifyInfo, evt *Event) {
	s.enrichGeo(evt)
	evt.HitID = uuid.NewString()
	if evt.TriggeredAt.IsZero() {
		evt.TriggeredAt = time.Now().UTC()
	}
	evt.NotifyStatus = s.initialStatus(ctx, info, evt.SourceIP)
}

func (s *Service) insertionOf(evt Event) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		err := s.repo.Insert(ctx, &evt)
		if err != nil && !core.CanWorkLater(err) {
			s.countOnly(ctx, evt.TokenID)
		}
		return err
	}
}

func (s *Service) alert(info NotifyInfo, evt *Event, stored error) {
	if stored != nil && !core.CanWorkLater(stored) {
		evt.HitID = ""
	}
	if evt.NotifyStatus == NotifyPending && s.notifier != nil {
		s.notifier.Notify(info, evt)
	}
}

func describeHit(at time.Time) string {
	return "hit at " + at.Format(time.RFC3339)
}

func (s *Service) countOnly(ctx context.Context, tokenID string) {
	if s.tokens == nil {
		return
	}
	if err := s.tokens.IncrementTriggerCount(ctx, tokenID); err != nil {
		s.logger.WarnContext(ctx, "increment trigger count",
			"error", err, "token_id", tokenID)
	}
}

func (s *Service) initialStatus(
	ctx context.Context,
	info NotifyInfo,
	sourceIP string,
) NotifyStatus {
	switch {
	case info.Muted:
		return NotifyMuted
	case s.dedupGate(ctx, info.TokenID, sourceIP):
		return NotifyPending
	default:
		return NotifyDeduped
	}
}

func (s *Service) enrichGeo(evt *Event) {
	if s.geo == nil || evt == nil || evt.SourceIP == "" {
		return
	}
	evt.AttachGeoIP(s.geo.Lookup(evt.SourceIP))
}

func (s *Service) dedupGate(
	ctx context.Context,
	tokenID, sourceIP string,
) bool {
	if s.rdb == nil {
		return true
	}
	key := DedupKey(tokenID, sourceIP)
	claimed, err := claimWindow.Run(
		ctx,
		s.rdb,
		[]string{key, dedupActivePrefix + tokenID},
		s.dedupTTL.Milliseconds(),
		clientip.Network(sourceIP),
	).Bool()
	if err != nil {
		s.logger.WarnContext(ctx, "dedup claim failed (fail-open)",
			"error", err, "key", key)
		return true
	}
	return claimed
}

func (s *Service) DeliveryFailed(info NotifyInfo, evt *Event) {
	if s.rdb == nil {
		return
	}
	ctx := context.Background()
	key := DedupKey(info.TokenID, evt.SourceIP)
	if err := s.rdb.ExpireLT(ctx, key, undeliveredTTL).Err(); err != nil {
		s.logger.WarnContext(ctx, "dedup window not shortened",
			"error", err, "key", key)
	}
}

func (s *Service) CountActiveDedup(
	ctx context.Context,
	tokenID string,
) (int64, error) {
	if s.rdb == nil {
		return 0, nil
	}
	n, err := s.rdb.SCard(ctx, dedupActivePrefix+tokenID).Result()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("dedup count: %w", err)
	}
	return n, nil
}

func (s *Service) RunRetentionLoop(
	ctx context.Context,
	interval time.Duration,
	perTokenLimit int,
) {
	if interval <= 0 || perTokenLimit <= 0 {
		s.logger.WarnContext(ctx, "retention loop disabled (invalid config)",
			"interval", interval, "limit", perTokenLimit)
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	s.logger.InfoContext(ctx, "retention loop started",
		"interval", interval, "per_token_limit", perTokenLimit)

	for {
		select {
		case <-ctx.Done():
			s.logger.InfoContext(ctx, "retention loop stopped")
			return
		case <-ticker.C:
			s.prune(ctx, interval, perTokenLimit)
		}
	}
}

func (s *Service) prune(
	ctx context.Context,
	limit time.Duration,
	perTokenLimit int,
) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	n, err := s.repo.PruneToLimit(ctx, perTokenLimit)
	if err != nil {
		s.logger.WarnContext(ctx, "retention loop: prune failed",
			"error", err, "per_token_limit", perTokenLimit)
		return
	}
	if n > 0 {
		s.logger.InfoContext(ctx, "retention loop: pruned events",
			"deleted", n, "per_token_limit", perTokenLimit)
	}
}
