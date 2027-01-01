/*
©AngelaMos | 2026
serve.go

The serve subcommand starts all honeypot services

Loads configuration, brings the PostgreSQL schema up to date, registers
the sensor, sets up the Redis client, creates the event bus and the feed
of processed events, instantiates each enabled honeypot service, wires
them into an errgroup, and blocks until signal or error. Every service
implements types.Service and runs in its own goroutine. Nothing contacts
Redis before the first event, so hive starts without it as well. SSH is
left out if it has no usable host keys, and only the log says so.

An event keeps the location that was known when it arrived. The services
therefore wait while missing GeoIP databases are downloaded, but only
for a moment, as the network may be slow or not there at all.

The services stop first. The workers behind them do not see the signal.
They finish once their queues are closed and empty, so that the last
events and the ends of open sessions are stored, and are abandoned when
that takes longer than the shutdown timeout. The Redis stream is only a
copy and gets a moment at the end, as Redis may be out of reach.
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/CarterPerez-dev/hive/internal/api"
	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/ftpd"
	"github.com/CarterPerez-dev/hive/internal/geo"
	"github.com/CarterPerez-dev/hive/internal/httpd"
	"github.com/CarterPerez-dev/hive/internal/intel"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/internal/mysqld"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/redisd"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/internal/smbd"
	"github.com/CarterPerez-dev/hive/internal/sshd"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/internal/ui"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start all honeypot services",
		Long: `Start the honeypot network with all enabled services. Each
protocol honeypot runs in its own goroutine, publishing events
to a shared event bus for processing and storage. Pending
database migrations are applied and missing GeoIP databases
downloaded first.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServe(cmd.Context())
		},
	}
}

func runServe(ctx context.Context) error {
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	logger := buildLogger(cfg)

	ui.PrintBanner()

	connections := ratelimit.NewIPLimiter(
		rate.Every(config.DefaultRateLimitInterval),
		config.DefaultRateLimitBurst,
	)
	defer connections.Stop()
	budget := ratelimit.NewIPLimiter(
		config.DefaultEventRate, config.DefaultEventBurst,
	)
	defer budget.Stop()

	pgStore, err := openStore(ctx, cfg, &logger)
	if err != nil {
		return err
	}
	defer pgStore.Close()

	redisStreamer, err := store.NewRedisStreamer(cfg.Stream)
	if err != nil {
		return fmt.Errorf("connecting to redis stream: %w", err)
	}
	defer func() { _ = redisStreamer.Close() }()

	geoLookup, err := geo.NewLookup(ctx, cfg.GeoIP, pgStore, logger)
	if err != nil {
		return fmt.Errorf("loading geoip database: %w", err)
	}
	defer func() { _ = geoLookup.Close() }()

	journal := session.NewJournal(pgStore, logger)
	tracker := session.NewTracker()
	tracker.SetOnStart(journal.Record)
	tracker.SetOnEnd(journal.Record)

	bus, feed, records := event.NewBus(), event.NewBus(), event.NewBus()
	detector := mitre.NewDetector()
	processor := event.NewProcessor(
		config.DefaultProcessorWorkers,
		bus, feed, records,
		geoLookup, detector, logger,
	)
	recorder := event.NewStorage(
		config.DefaultStorageWorkers,
		records, pgStore, intel.NewExtractor(), logger,
	)
	forwarder := event.NewForwarder(feed, redisStreamer, logger)

	services := buildServices(
		cfg, event.NewPublisher(bus, budget),
		&logger, tracker, connections,
	)

	apiSvc := api.New(
		pgStore, feed, detector.Index(),
		tracker, cfg, &logger,
	)
	services = append(services, apiSvc)

	background, abandon := context.WithCancel(
		context.WithoutCancel(ctx),
	)
	geoReady := make(chan struct{})
	var upkeep sync.WaitGroup
	defer upkeep.Wait()
	defer abandon()
	upkeep.Go(func() { bus.ReportDrops(background, logger) })
	upkeep.Go(func() { records.ReportDrops(background, logger) })
	upkeep.Go(func() { keepPartitions(background, pgStore, logger) })
	upkeep.Go(func() { geoLookup.KeepCurrent(background, geoReady) })

	var enrichment, storage, stream errgroup.Group
	enrichment.Go(func() error { return processor.Start(background) })
	storage.Go(func() error { return recorder.Start(background) })
	storage.Go(func() error { return journal.Start(background) })
	stream.Go(func() error { return forwarder.Start(background) })

	err = runServices(ctx, services, geoReady, &logger)

	deadline := time.AfterFunc(
		config.DefaultShutdownTimeout, abandon,
	)
	bus.Shutdown()
	journal.Close()
	lost := enrichment.Wait()
	records.Shutdown()
	if lost = errors.Join(lost, storage.Wait()); lost != nil {
		err = errors.Join(err, fmt.Errorf(
			"storing the queued events: %w", lost,
		))
	}

	deadline.Reset(config.DefaultStreamDrainTimeout)
	feed.Shutdown()
	return errors.Join(err, stream.Wait())
}

func runServices(
	ctx context.Context,
	services []types.Service,
	geoReady <-chan struct{},
	logger *zerolog.Logger,
) error {
	select {
	case <-geoReady:
	case <-ctx.Done():
	case <-time.After(config.DefaultGeoIPStartupWait):
		logger.Warn().
			Msg("geoip download takes long, starting without it")
	}

	logger.Info().
		Int("services", len(services)).
		Msg("starting honeypot network")

	g, ctx := errgroup.WithContext(ctx)
	for _, svc := range services {
		logger.Info().
			Str("service", svc.Name()).
			Msg("service enabled")
		g.Go(func() error {
			return svc.Start(ctx)
		})
	}
	return g.Wait()
}

func openStore(
	ctx context.Context, cfg *config.Config, logger *zerolog.Logger,
) (*store.PgxStore, error) {
	if err := applyMigrations(ctx, cfg, logger); err != nil {
		return nil, fmt.Errorf("applying migrations: %w", err)
	}

	pgStore, err := store.NewPgxStore(ctx, cfg.Database)
	if err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}

	if err := pgStore.EnsurePartitions(ctx, time.Now()); err != nil {
		pgStore.Close()
		return nil, fmt.Errorf("creating table partitions: %w", err)
	}

	if err := pgStore.UpsertSensor(ctx, &types.Sensor{
		ID:        cfg.Sensor.ID,
		Hostname:  cfg.Sensor.Hostname,
		Region:    cfg.Sensor.Region,
		Services:  cfg.EnabledServices(),
		StartedAt: time.Now().UTC(),
		Status:    types.SensorActive,
	}); err != nil {
		pgStore.Close()
		return nil, fmt.Errorf("registering sensor: %w", err)
	}

	return pgStore, nil
}

type partitioner interface {
	EnsurePartitions(ctx context.Context, now time.Time) error
}

func keepPartitions(
	ctx context.Context, tables partitioner, logger zerolog.Logger,
) {
	ticker := time.NewTicker(config.DefaultPartitionInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := tables.EnsurePartitions(ctx, now); err != nil {
				logger.Error().Err(err).
					Msg("failed to create the next partitions")
			}
		}
	}
}

func buildLogger(cfg *config.Config) zerolog.Logger {
	level := zerolog.InfoLevel
	if flagVerbose {
		level = zerolog.DebugLevel
	}

	switch cfg.Log.Level {
	case "debug":
		level = zerolog.DebugLevel
	case "warn":
		level = zerolog.WarnLevel
	case "error":
		level = zerolog.ErrorLevel
	}

	if cfg.Log.JSONFormat {
		return zerolog.New(os.Stdout).
			Level(level).
			With().
			Timestamp().
			Str("sensor", cfg.Sensor.ID).
			Logger()
	}

	return zerolog.New(
		zerolog.ConsoleWriter{
			Out:        os.Stdout,
			TimeFormat: time.Kitchen,
		},
	).Level(level).
		With().
		Timestamp().
		Str("sensor", cfg.Sensor.ID).
		Logger()
}

func buildServices(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) []types.Service {
	var services []types.Service

	if cfg.SSH.Enabled {
		hostkeys, err := sshd.LoadOrGenerateHostKeys(
			cfg.SSH.HostKeyPath,
		)
		if err != nil {
			logger.Error().Err(err).
				Msg("ssh host key unavailable")
		} else {
			services = append(services,
				sshd.New(
					cfg, events, logger,
					tracker, limiter, hostkeys,
				),
			)
		}
	}

	if cfg.HTTP.Enabled {
		services = append(services,
			httpd.New(
				cfg, events, logger, tracker, limiter,
			),
		)
	}

	if cfg.FTP.Enabled {
		services = append(services,
			ftpd.New(
				cfg, events, logger, tracker, limiter,
			),
		)
	}

	if cfg.SMB.Enabled {
		services = append(services,
			smbd.New(
				cfg, events, logger, tracker, limiter,
			),
		)
	}

	if cfg.MySQL.Enabled {
		services = append(services,
			mysqld.New(
				cfg, events, logger, tracker, limiter,
			),
		)
	}

	if cfg.Redis.Enabled {
		services = append(services,
			redisd.New(
				cfg, events, logger, tracker, limiter,
			),
		)
	}

	return services
}
