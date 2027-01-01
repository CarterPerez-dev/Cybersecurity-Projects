/*
©AngelaMos | 2026
main.go

Entry point of the backend, one process for the API and all feeds

run applies the migrations, creates the JWT key if there is none, and starts a
goroutine for the event bus and for each enabled collector. Then it serves the
API until SIGINT or SIGTERM, or until one of them fails. A second signal ends
the process at once. Every route that needs Postgres or Redis has a deadline,
which a WebSocket must not have. With -healthcheck the binary only asks a
running server whether it is alive, at the port of the configuration, and
-create-admin makes somebody an admin.

Connects to:
  config.go - Load() has the settings and picks IODA or Radar for the outages
  collectors - run() creates the enabled ones and gives them the bus
  bus.go - takes the events to the snapshot, the browsers and the alert engine
  abuseipdb, greynoise, isc - look up addresses for cfradar and dshield
  server.go - serves the routes until the process has to stop
  stages.go - stops the goroutines one after the other
  create_admin.go - has the command behind -create-admin
*/

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/admin"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/heartbeat"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/iss"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/swpc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/greynoise"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/isc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/health"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/intel"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/retention"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/server"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/snapshot"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ws"
)

const (
	drainDelay         = 5 * time.Second
	healthcheckTimeout = 3 * time.Second
)

type abuseipdbEnricher struct {
	abuse *abuseipdb.Cached
}

func (a abuseipdbEnricher) Lookup(
	ctx context.Context,
	ip string,
) (cfradar.Enrichment, error) {
	v, err := a.abuse.Lookup(ctx, ip)
	if err != nil && !errors.Is(err, abuseipdb.ErrUnknownIP) {
		return cfradar.Enrichment{}, err
	}
	return cfradar.Enrichment{
		Country:         v.CountryCode,
		AbuseConfidence: v.AbuseConfidenceScore,
		ISP:             v.ISP,
	}, nil
}

type scanSourceEnricher struct {
	isc   *isc.Cached
	abuse *abuseipdb.Cached
	gn    *greynoise.Cached
}

func (e scanSourceEnricher) Lookup(
	ctx context.Context,
	ip string,
) (dshield.DShieldEnrichment, error) {
	out := dshield.DShieldEnrichment{}
	if e.gn != nil {
		if v, err := e.gn.Lookup(ctx, ip); err == nil {
			out.Classification = v.Classification
			out.Actor = v.Name
		}
	}
	if e.abuse != nil {
		if v, err := e.abuse.Lookup(ctx, ip); err == nil {
			out.Country = v.CountryCode
		}
	}
	if out.Country != "" {
		return out, nil
	}
	country, err := e.isc.Lookup(ctx, ip)
	if err != nil && !errors.Is(err, isc.ErrUnknownIP) {
		return out, err
	}
	out.Country = country
	return out, nil
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	healthcheck := flag.Bool(
		"healthcheck",
		false,
		"probe local /healthz and exit 0 if healthy, 1 otherwise",
	)
	adminEmail := flag.String(
		"create-admin",
		"",
		"give the account with this email the admin role and a new password, "+
			"creating it if needed, print the password and exit",
	)
	flag.Parse()

	var err error
	switch {
	case *healthcheck:
		err = checkHealth(*configPath)
	case *adminEmail != "":
		err = createAdmin(*configPath, *adminEmail)
	default:
		err = run(*configPath)
	}
	if err != nil {
		slog.Error("application error", "error", err)
		os.Exit(1)
	}
}

func checkHealth(configPath string) error {
	server, err := config.LoadServer(configPath)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: healthcheckTimeout}
	resp, err := client.Get("http://" + server.LocalAddress() + "/healthz")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check: status %d", resp.StatusCode)
	}
	return nil
}

//nolint:funlen // bootstrap code is inherently verbose
func run(configPath string) error {
	ctx, stop := untilSignalled()
	defer stop()

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	logger := setupLogger(cfg.Log)
	slog.SetDefault(logger)

	logger.Info("starting application",
		"name", cfg.App.Name,
		"version", cfg.App.Version,
		"environment", cfg.App.Environment,
	)

	var telemetry *core.Telemetry
	if cfg.Otel.Enabled {
		tel, telErr := core.NewTelemetry(ctx, cfg.Otel, cfg.App)
		if telErr != nil {
			logger.Warn("failed to initialize telemetry", "error", telErr)
		} else {
			telemetry = tel
			logger.Info("OpenTelemetry tracer initialized",
				"endpoint", cfg.Otel.Endpoint,
			)
		}
	}

	db, err := core.NewDatabase(ctx, cfg.Database)
	if err != nil {
		return err
	}
	logger.Info("database connected",
		"max_open_conns", cfg.Database.MaxOpenConns,
		"max_idle_conns", cfg.Database.MaxIdleConns,
	)

	if migrateErr := core.RunMigrations(
		ctx,
		db.DB.DB,
		logger,
	); migrateErr != nil {
		return migrateErr
	}

	redis, err := core.NewRedis(ctx, cfg.Redis)
	if err != nil {
		return err
	}
	logger.Info("redis connected",
		"pool_size", cfg.Redis.PoolSize,
	)

	if keyErr := ensureJWTKey(cfg.JWT.PrivateKeyPath, logger); keyErr != nil {
		return keyErr
	}

	jwtManager, err := auth.NewJWTManager(cfg.JWT)
	if err != nil {
		return err
	}
	logger.Info("JWT manager initialized",
		"algorithm", "ES256",
		"key_id", jwtManager.GetKeyID(),
	)

	userRepo := user.NewRepository(db.DB)
	userSvc := user.NewService(userRepo)
	userHandler := user.NewHandler(userSvc)

	authRepo := auth.NewRepository(db.DB)
	authSvc := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo:         authRepo,
		JWT:          jwtManager,
		UserProvider: userSvc,
	})
	authVerifier := auth.NewVerifier(jwtManager, authSvc, userSvc)
	authHandler := auth.NewHandlerWithConfig(auth.HandlerConfig{
		Service:          authSvc,
		TrustedProxyHops: cfg.Server.TrustedProxyHops,
		SecureCookies:    cfg.IsProduction(),
	})

	var notifSvc *notifications.Service
	if cfg.Notifications.EncryptionKey != "" {
		enc, encErr := notifications.NewEncryptor(
			cfg.Notifications.EncryptionKey,
		)
		if encErr != nil {
			logger.Warn(
				"notifications disabled: invalid encryption key",
				"error", encErr,
			)
		} else {
			notifSvc = notifications.NewService(
				notifications.NewRepository(db.DB),
				enc,
				notifications.NewSender(notifications.SenderConfig{}),
				cfg.App.PublicURL,
				logger.With("service", "notifications"),
			)
		}
	} else {
		logger.Warn(
			"notifications disabled: NOTIFICATION_ENCRYPTION_KEY not set",
		)
	}
	notifHandler := notifications.NewHandler(notifSvc)

	alertsRepo := alerts.NewRepository(db.DB)
	authSvc.SetRuleSeeder(func(ctx context.Context, userID string) error {
		return alertsRepo.SeedDefaults(ctx, userID)
	})
	alertsHandler := alerts.NewHandler(alertsRepo)

	healthHandler := health.NewHandler(db, redis)

	adminHandler := admin.NewHandler(admin.HandlerConfig{
		DBStats:    db.Stats,
		RedisStats: redis.PoolStats,
		DBPing:     db.Ping,
		RedisPing:  redis.Ping,
	})

	snapStore := snapshot.NewStore(redis.Client)
	snapHandler := snapshot.NewHandler(snapStore)

	cveRepo := cve.NewRepo(db.DB)
	kevRepo := kev.NewRepo(db.DB)
	cfradarRepo := cfradar.NewRepo(db.DB)
	outageSource := ioda.Name
	if cfg.Collectors.CFRadar.Enabled {
		outageSource = cfradar.Name
	}
	outageRepo := outage.NewRepo(db.DB, outageSource)
	ransomwareRepo := ransomware.NewRepo(db.DB)
	usgsRepo := usgs.NewRepo(db.DB)
	intelHandler := intel.NewHandler(intel.HandlerConfig{
		CVE:        cveRepo,
		KEV:        kevRepo,
		CFRadar:    cfradarRepo,
		Outages:    outageRepo,
		Ransomware: ransomwareRepo,
		USGS:       usgsRepo,
		News:       wikipedia.NewRepo(db.DB),
	})

	hub := ws.NewHub(ws.HubConfig{
		Logger:         logger,
		MaxSubscribers: cfg.Server.WSMaxSubscribers,
	})
	wsHandler := ws.NewHandlerWithConfig(ws.HandlerConfig{
		Hub:              hub,
		MaxConnsPerIP:    cfg.Server.WSMaxConnsPerIP,
		TrustedProxyHops: cfg.Server.TrustedProxyHops,
	})

	snapPersister := snapshot.NewPersister(snapStore, logger)
	eventBus := bus.New(bus.Config{
		BufferSize:  512,
		Persister:   snapPersister,
		Broadcaster: ws.HubBroadcaster{Hub: hub},
		Logger:      logger,
	})

	beat := heartbeat.New(heartbeat.Config{
		Interval: 5 * time.Second,
		Emitter:  eventBus,
	})

	collectorState := state.NewRepo(db.DB)
	stateHandler := state.NewHandler(
		collectorState,
		pollIntervals(cfg.Collectors),
	)

	var alertsEngine *alerts.Engine
	if notifSvc != nil {
		notifBridge := notifications.NewBridge(
			notifSvc,
			logger.With("service", "alerts"),
		)
		alertsEngine = alerts.NewEngine(alerts.EngineConfig{
			Repo:      alertsRepo,
			Notifier:  notifBridge,
			Loader:    notifBridge,
			Cooldowns: alerts.NewRedisCooldown(redis.Client),
			Logger:    logger.With("component", "alerts.engine"),
		})
	} else {
		logger.Info(
			"alerts engine disabled (notifications module not configured)",
		)
	}

	background := newPipeline(eventBus, snapPersister, alertsEngine)
	collectors := background.collectors
	collectors.run(beat.Run)
	collectors.run(func(ctx context.Context) error {
		return retention.Run(ctx, db.DB, logger)
	})

	var abuse *abuseipdb.Cached
	if cfg.Collectors.AbuseIPDB.Enabled &&
		cfg.Collectors.AbuseIPDB.APIKey != "" {
		abuse = abuseipdb.NewCached(
			abuseipdb.NewClient(
				abuseipdb.ClientConfig{APIKey: cfg.Collectors.AbuseIPDB.APIKey},
			),
			redis.Client,
		)
	}

	if cfg.Collectors.DShield.Enabled {
		var gnCached *greynoise.Cached
		if cfg.Collectors.GreyNoise.Enabled &&
			cfg.Collectors.GreyNoise.APIKey != "" {
			gnCached = greynoise.NewCached(
				greynoise.NewClient(
					greynoise.ClientConfig{
						APIKey: cfg.Collectors.GreyNoise.APIKey,
					},
				),
				redis.Client,
			)
		}
		coll := dshield.NewCollector(dshield.CollectorConfig{
			Interval:  cfg.Collectors.DShield.Interval,
			Fetcher:   dshield.NewClient(dshield.ClientConfig{}),
			Persister: dshield.NewRepo(db.DB),
			Emitter:   eventBus,
			State:     collectorState,
			Enricher: scanSourceEnricher{
				isc: isc.NewCached(
					isc.NewClient(isc.ClientConfig{}),
					redis.Client,
				),
				abuse: abuse,
				gn:    gnCached,
			},
			Logger: logger.With("collector", "dshield"),
		})
		collectors.run(coll.Run)
	}

	outages := outage.NewTracker(outage.TrackerConfig{
		Source:  outageSource,
		Repo:    outageRepo,
		Emitter: eventBus,
		Logger:  logger.With("collector", outageSource),
	})

	if cfg.Collectors.IODA.Enabled {
		coll := ioda.NewCollector(ioda.CollectorConfig{
			Interval: cfg.Collectors.IODA.Interval,
			Fetcher:  ioda.NewClient(ioda.ClientConfig{}),
			Outages:  outages,
			State:    collectorState,
			Logger:   logger.With("collector", "ioda"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.CFRadar.Enabled {
		var enricher cfradar.Enricher
		if abuse != nil {
			enricher = abuseipdbEnricher{abuse: abuse}
		}
		coll := cfradar.NewCollector(cfradar.CollectorConfig{
			Interval:      cfg.Collectors.CFRadar.Interval,
			MinConfidence: cfg.Collectors.CFRadar.MinConfidence,
			Fetcher: cfradar.NewClient(
				cfradar.ClientConfig{
					BearerToken: cfg.Collectors.CFRadar.BearerToken,
				},
			),
			Outages:  outages,
			Repo:     cfradarRepo,
			Emitter:  eventBus,
			State:    collectorState,
			Enricher: enricher,
			Logger:   logger.With("collector", "cfradar"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.CVE.Enabled {
		coll := cve.NewCollector(cve.CollectorConfig{
			Interval:     cfg.Collectors.CVE.Interval,
			EPSSInterval: cfg.Collectors.CVE.EPSSInterval,
			NVD: cve.NewNVDClient(
				cve.NVDClientConfig{APIKey: cfg.Collectors.CVE.NVDAPIKey},
			),
			EPSS:    cve.NewEPSSClient(cve.EPSSClientConfig{}),
			Repo:    cve.NewRepo(db.DB),
			Emitter: eventBus,
			State:   collectorState,
			Logger:  logger.With("collector", "cve"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.KEV.Enabled {
		coll := kev.NewCollector(kev.CollectorConfig{
			Interval: cfg.Collectors.KEV.Interval,
			Fetcher:  kev.NewClient(kev.ClientConfig{}),
			Repo:     kev.NewRepo(db.DB),
			Emitter:  eventBus,
			State:    collectorState,
			Logger:   logger.With("collector", "kev"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.Ransomware.Enabled {
		coll := ransomware.NewCollector(ransomware.CollectorConfig{
			Interval: cfg.Collectors.Ransomware.Interval,
			Slot:     ratelimit.NewSlot(redis.Client, ransomware.Name),
			Fetcher:  ransomware.NewClient(ransomware.ClientConfig{}),
			Repo:     ransomware.NewRepo(db.DB),
			Emitter:  eventBus,
			State:    collectorState,
			Logger:   logger.With("collector", "ransomware"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.Coinbase.Enabled {
		coll := coinbase.NewCollector(coinbase.CollectorConfig{
			URL:        cfg.Collectors.Coinbase.URL,
			ProductIDs: cfg.Collectors.Coinbase.ProductIDs,
			Repo:       coinbase.NewRepo(db.DB),
			Emitter:    eventBus,
			State:      collectorState,
			Throttle:   cfg.Collectors.Coinbase.Throttle,
			Logger:     logger.With("collector", "coinbase"),
		})
		collectors.run(coll.Run)
	} else if err := snapStore.Forget(
		ctx, events.TopicCoinbasePrice,
	); err != nil {
		return err
	}

	if cfg.Collectors.USGS.Enabled {
		coll := usgs.NewCollector(usgs.CollectorConfig{
			Interval: cfg.Collectors.USGS.Interval,
			Fetcher:  usgs.NewClient(usgs.ClientConfig{}),
			Repo:     usgs.NewRepo(db.DB),
			Emitter:  eventBus,
			State:    collectorState,
			Logger:   logger.With("collector", "usgs"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.SWPC.Enabled {
		coll := swpc.NewCollector(swpc.CollectorConfig{
			FastInterval: cfg.Collectors.SWPC.FastInterval,
			SlowInterval: cfg.Collectors.SWPC.SlowInterval,
			Fetcher:      swpc.NewClient(swpc.ClientConfig{}),
			Emitter:      eventBus,
			State:        collectorState,
			Logger:       logger.With("collector", "swpc"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.Wikipedia.Enabled {
		coll := wikipedia.NewCollector(wikipedia.CollectorConfig{
			Interval: cfg.Collectors.Wikipedia.Interval,
			Fetcher:  wikipedia.NewClient(wikipedia.ClientConfig{}),
			Repo:     wikipedia.NewRepo(db.DB),
			Emitter:  eventBus,
			State:    collectorState,
			Logger:   logger.With("collector", "wikipedia"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.GDELT.Enabled {
		coll := gdelt.NewCollector(gdelt.CollectorConfig{
			Interval: cfg.Collectors.GDELT.Interval,
			Fetcher:  gdelt.NewClient(gdelt.ClientConfig{}),
			Repo:     gdelt.NewRepo(db.DB),
			Emitter:  eventBus,
			State:    collectorState,
			Logger:   logger.With("collector", "gdelt"),
		})
		collectors.run(coll.Run)
	}

	if cfg.Collectors.ISS.Enabled {
		coll := iss.NewCollector(iss.CollectorConfig{
			PositionInterval: cfg.Collectors.ISS.PositionInterval,
			TLEInterval:      cfg.Collectors.ISS.TLEInterval,
			Fetcher:          iss.NewClient(iss.ClientConfig{}),
			TLEStore:         iss.NewTLEStore(redis.Client),
			Emitter:          eventBus,
			State:            collectorState,
			Logger:           logger.With("collector", "iss"),
		})
		collectors.run(coll.Run)
	}

	logger.Info("collectors started",
		"heartbeat", true,
		"dshield", cfg.Collectors.DShield.Enabled,
		"ioda", cfg.Collectors.IODA.Enabled,
		"cfradar", cfg.Collectors.CFRadar.Enabled,
		"cve", cfg.Collectors.CVE.Enabled,
		"kev", cfg.Collectors.KEV.Enabled,
		"ransomware", cfg.Collectors.Ransomware.Enabled,
		"coinbase", cfg.Collectors.Coinbase.Enabled,
		"usgs", cfg.Collectors.USGS.Enabled,
		"swpc", cfg.Collectors.SWPC.Enabled,
		"wikipedia", cfg.Collectors.Wikipedia.Enabled,
		"gdelt", cfg.Collectors.GDELT.Enabled,
		"iss", cfg.Collectors.ISS.Enabled,
	)

	srv := server.New(server.Config{
		ServerConfig:  cfg.Server,
		HealthHandler: healthHandler,
		Logger:        logger,
	})

	router := srv.Router()
	useMiddleware(router, cfg, redis, logger)

	healthHandler.RegisterRoutes(router)

	router.Get("/.well-known/jwks.json", jwtManager.GetJWKSHandler())

	authenticator := middleware.Authenticator(authVerifier)
	adminOnly := middleware.RequireAdmin

	router.Route("/v1", func(r chi.Router) {
		r.Get("/healthz", healthHandler.Liveness)
		r.Get("/readyz", healthHandler.Readiness)
		r.Get("/ws", wsHandler.ServeHTTP)

		r.Group(func(r chi.Router) {
			r.Use(middleware.Deadline(cfg.Server.RequestTimeout))

			r.Get("/snapshot", snapHandler.ServeHTTP)
			intelHandler.RegisterRoutes(r)
			stateHandler.RegisterRoutes(r)

			authHandler.RegisterRoutes(r, authenticator)

			userHandler.RegisterRoutes(r, authenticator)
			userHandler.RegisterAdminRoutes(r, authenticator, adminOnly)
			adminHandler.RegisterRoutes(r, authenticator, adminOnly)

			notifHandler.RegisterRoutes(r, authenticator)
			alertsHandler.RegisterRoutes(r, authenticator)
		})
	})

	failure := serveUntilStopped(
		ctx,
		srv,
		drainDelay+cfg.Server.ShutdownTimeout,
		background.inOrder()...,
	)

	if telemetry != nil {
		if err := telemetry.Shutdown(context.Background()); err != nil {
			logger.Error("telemetry shutdown error", "error", err)
		}
	}

	if err := redis.Close(); err != nil {
		logger.Error("redis close error", "error", err)
	}

	if err := db.Close(); err != nil {
		logger.Error("database close error", "error", err)
	}

	logger.Info("application stopped")
	return failure
}

func useMiddleware(
	router chi.Router,
	cfg *config.Config,
	redis *core.Redis,
	logger *slog.Logger,
) {
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger(logger))
	router.Use(
		middleware.NewRateLimiter(redis.Client, middleware.RateLimitConfig{
			Limit: middleware.PerWindow(
				cfg.RateLimit.Requests,
				cfg.RateLimit.Burst,
				cfg.RateLimit.Window,
			),
			KeyFunc: middleware.KeyByClientIP(cfg.Server.TrustedProxyHops),
		}).Handler,
	)
	router.Use(middleware.SecurityHeaders(cfg.IsProduction()))
	router.Use(middleware.CORS(cfg.CORS))
}

func ensureJWTKey(path string, logger *slog.Logger) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	logger.Warn("JWT key missing, generating", "path", path)
	return auth.GeneratePrivateKey(path)
}

func pollIntervals(cfg config.CollectorsConfig) map[string]time.Duration {
	intervals := map[string]time.Duration{}
	for _, collector := range []struct {
		name     string
		enabled  bool
		interval time.Duration
	}{
		{dshield.Name, cfg.DShield.Enabled, cfg.DShield.Interval},
		{ioda.Name, cfg.IODA.Enabled, cfg.IODA.Interval},
		{cfradar.Name, cfg.CFRadar.Enabled, cfg.CFRadar.Interval},
		{cve.Name, cfg.CVE.Enabled, cfg.CVE.Interval},
		{kev.Name, cfg.KEV.Enabled, cfg.KEV.Interval},
		{ransomware.Name, cfg.Ransomware.Enabled, cfg.Ransomware.Interval},
		{coinbase.Name, cfg.Coinbase.Enabled, coinbase.StateInterval},
		{usgs.Name, cfg.USGS.Enabled, cfg.USGS.Interval},
		{swpc.Name, cfg.SWPC.Enabled, cfg.SWPC.FastInterval},
		{wikipedia.Name, cfg.Wikipedia.Enabled, cfg.Wikipedia.Interval},
		{gdelt.Name, cfg.GDELT.Enabled, cfg.GDELT.Interval},
		{iss.Name, cfg.ISS.Enabled, cfg.ISS.PositionInterval},
		{iss.OrbitName, cfg.ISS.Enabled, cfg.ISS.TLEInterval},
	} {
		if collector.enabled {
			intervals[collector.name] = collector.interval
		}
	}
	return intervals
}

func setupLogger(cfg config.LogConfig) *slog.Logger {
	var handler slog.Handler

	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	opts := &slog.HandlerOptions{Level: level}

	if cfg.Format == "json" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}

	return slog.New(handler)
}
