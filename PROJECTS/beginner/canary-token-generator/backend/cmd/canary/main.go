/*
©AngelaMos | 2026
main.go

Entry point of the backend, which creates all parts and connects them

run starts the HTTP server, the MySQL decoy if it is enabled, and the loops that
prune events and renew the GeoIP databases. It opens the port of the decoy
before anything else and gives up if it can't, because the form would go on to
offer tokens that never report a hit. After SIGINT or SIGTERM it ends all of
them, gives Postgres a last chance to take the hits that it has not taken yet,
and sends the alerts that are still waiting. The alerts come second, because
such a hit can bring one more. Redis and Postgres are closed last, because the
outcome of the alerts goes into them. A shutdown can take 45 seconds, which is
why stop_grace_period in compose.yml is 50.

Connects to:
  config.go - Load() reads the settings
  server.go - the HTTP server that gets its routes in mountRouter
  service.go (token), service.go (event), service.go (notify) - created here
  spool.go - keeps everything that belongs to a hit until it is stored
  server.go (mysql) - Listen() and Serve() are the decoy
  integration_test.go - builds its stack with the functions below
*/

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/admin"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/geoip"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/health"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify/telegram"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify/webhook"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/server"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/registry"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/turnstile"
)

const (
	drainDelay            = 5 * time.Second
	telemetryFlushTimeout = 5 * time.Second
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	flag.Parse()

	if err := run(*configPath); err != nil {
		slog.Error("application error", "error", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer stop()

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	logger := setupLogger(cfg.Log)
	slog.SetDefault(logger)
	logger.Info("starting canary-token-generator",
		"version", cfg.App.Version,
		"environment", cfg.App.Environment,
	)

	if err = middleware.SetTrustedProxyCIDRs(
		cfg.Server.TrustedProxyCIDRs,
	); err != nil {
		return fmt.Errorf("trusted proxy cidrs: %w", err)
	}

	mysqlListener, err := listenForMySQL(ctx, cfg.MySQL)
	if err != nil {
		return err
	}

	telemetry := initTelemetry(ctx, cfg, logger)

	db, err := core.NewDatabase(ctx, cfg.Database)
	if err != nil {
		return err
	}
	logger.Info("database connected")

	if err = core.RunMigrations(db.SQLDB()); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	logger.Info("migrations applied")

	tokenRepo := token.NewRepository(db.DB)
	eventRepo := event.NewRepository(db.DB)

	rdb, err := core.NewRedis(ctx, cfg.Redis)
	if err != nil {
		return err
	}
	logger.Info("redis connected")

	var wg sync.WaitGroup
	geo, geoCloser := startGeoIP(ctx, cfg, logger, &wg)
	defer geoCloser()

	whSender := newWebhookSender(cfg)
	spool := core.NewSpool(logger)
	notifySvc, eventSvc := buildEventStack(
		cfg, logger, eventRepo, tokenRepo, spool, rdb, geo, whSender,
	)
	tokenSvc, verifier, healthH, tokenH := buildHTTPDeps(
		cfg, logger, db, rdb, eventRepo, tokenRepo, spool, eventSvc, whSender,
	)
	adminH := admin.NewHandler(tokenRepo, eventRepo, tokenSvc, logger)
	srv := mountRouter(cfg, logger, rdb, healthH, tokenH, adminH, verifier)

	spawnMySQLDecoy(ctx, mysqlListener, &wg, tokenSvc, eventSvc)
	spawnRetentionLoop(ctx, cfg, &wg, eventSvc)

	errChan := make(chan error, 1)
	go func() { errChan <- srv.Start() }()

	select {
	case startErr := <-errChan:
		return startErr
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	serveErr := stopServing(cfg, logger, srv)
	closeErr := drainAndClose(
		cfg, logger, &wg, notifySvc, spool, telemetry, rdb, db,
	)
	return errors.Join(serveErr, closeErr)
}

func buildHTTPDeps(
	cfg *config.Config,
	logger *slog.Logger,
	db *core.Database,
	rdb *core.Redis,
	eventRepo *event.Repository,
	tokenRepo *token.Repository,
	spool *core.Spool,
	eventSvc *event.Service,
	whSender *webhook.Sender,
) (*token.Service, *turnstile.Verifier, *health.Handler, *token.Handler) {
	types := registry.Config{
		BaseURL:         cfg.Canary.BaseURL,
		MySQLEnabled:    cfg.MySQL.Enabled,
		MySQLPublicHost: cfg.MySQL.PublicHost,
		MySQLPublicPort: cfg.MySQL.PublicPort,
	}
	disabled := registry.Disabled(types)
	for kind, reason := range disabled {
		logger.Info("token type disabled", "type", kind, "reason", reason)
	}
	tokenSvc := token.NewService(
		tokenRepo,
		registryAdapter{r: registry.Build(types)},
		token.ServiceConfig{
			BaseURL:         cfg.Canary.BaseURL,
			ManageURL:       cfg.Canary.ManageURL,
			ValidateWebhook: whSender.Validate,
		},
	)
	verifier := turnstile.NewVerifier(
		turnstile.Config{SecretKey: cfg.Turnstile.SecretKey},
		rdb.Client,
	)
	healthH := health.NewHandler(logger, db, rdb)
	tokenH := token.NewHandler(
		tokenSvc,
		token.Recorder{Events: eventSvc},
		&fingerprintRecorderAdapter{
			repo:   eventRepo,
			spool:  spool,
			window: cfg.Notify.FingerprintWindow,
		},
		eventRepo,
		eventSvc,
		logger,
		disabled,
	)
	return tokenSvc, verifier, healthH, tokenH
}

func newWebhookSender(cfg *config.Config) *webhook.Sender {
	return webhook.NewSender(webhook.Config{
		ManageURL:         cfg.Canary.ManageURL,
		HMACSecret:        cfg.Notify.WebhookHMACSecret,
		MaxTries:          cfg.Notify.MaxTries,
		MaxElapsed:        cfg.Notify.MaxElapsed,
		InitialInterval:   cfg.Notify.InitialInterval,
		AllowPrivateHosts: cfg.Notify.WebhookAllowPrivateHosts,
	})
}

func buildEventStack(
	cfg *config.Config,
	logger *slog.Logger,
	eventRepo *event.Repository,
	tokenRepo *token.Repository,
	spool *core.Spool,
	rdb *core.Redis,
	geo geoip.Lookuper,
	whSender *webhook.Sender,
) (*notify.Service, *event.Service) {
	tgSender := telegram.NewSender(telegram.Config{
		APIBase:         cfg.Notify.TelegramAPIBase,
		ManageURL:       cfg.Canary.ManageURL,
		MaxTries:        cfg.Notify.MaxTries,
		MaxElapsed:      cfg.Notify.MaxElapsed,
		InitialInterval: cfg.Notify.InitialInterval,
	})

	notifySvc := notify.NewService(
		&statusWriterAdapter{repo: eventRepo, spool: spool},
		notify.WithLogger(logger),
		notify.WithSendTimeout(cfg.Notify.SendTimeout),
	)
	notifySvc.Register(tgSender, whSender)

	eventSvc := event.NewService(
		eventRepo,
		tokenRepo,
		rdb.Client,
		notifySvc,
		event.ServiceConfig{
			DedupTTL: cfg.Notify.DedupTTL,
			Logger:   logger,
			GeoIP:    geo,
			Spool:    spool,
		},
	)
	notifySvc.OnFailure(eventSvc.DeliveryFailed)
	return notifySvc, eventSvc
}

func startGeoIP(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	wg *sync.WaitGroup,
) (geoip.Lookuper, func()) {
	svc := geoip.Open(geoip.Config{
		Dir:               cfg.GeoIP.Dir,
		MaxMindAccountID:  cfg.GeoIP.MaxMindAccountID,
		MaxMindLicenseKey: cfg.GeoIP.MaxMindLicenseKey,
		Logger:            logger,
	})
	wg.Go(func() { svc.RunUpdateLoop(ctx) })
	return svc, func() {
		if cErr := svc.Close(); cErr != nil {
			logger.Warn("geoip close error", "error", cErr)
		}
	}
}

func listenForMySQL(
	ctx context.Context,
	cfg config.MySQLConfig,
) (net.Listener, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	return mysql.Listen(ctx, cfg.Addr)
}

func spawnMySQLDecoy(
	ctx context.Context,
	listener net.Listener,
	wg *sync.WaitGroup,
	tokenSvc *token.Service,
	eventSvc *event.Service,
) {
	if listener == nil {
		return
	}
	handler := mysql.NewHandler(
		tokenSvc,
		token.Recorder{Events: eventSvc},
	)
	wg.Go(func() { mysql.Serve(ctx, listener, handler) })
}

func spawnRetentionLoop(
	ctx context.Context,
	cfg *config.Config,
	wg *sync.WaitGroup,
	eventSvc *event.Service,
) {
	if cfg.Notify.RetentionInterval <= 0 || cfg.Notify.RetentionLimit <= 0 {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		eventSvc.RunRetentionLoop(
			ctx,
			cfg.Notify.RetentionInterval,
			cfg.Notify.RetentionLimit,
		)
	}()
}

func mountRouter(
	cfg *config.Config,
	logger *slog.Logger,
	rdb *core.Redis,
	healthH *health.Handler,
	tokenH *token.Handler,
	adminH *admin.Handler,
	verifier *turnstile.Verifier,
) *server.Server {
	srv := server.New(server.Config{
		ServerConfig:  cfg.Server,
		HealthHandler: healthH,
		Logger:        logger,
	})
	r := srv.Router()

	r.Use(middleware.Tracing(health.IsProbe))
	r.Use(middleware.RequestID)
	r.Use(middleware.Logger(logger))
	r.Use(middleware.Recovery(logger))
	r.Use(middleware.SecurityHeaders(cfg.IsProduction()))

	healthH.RegisterRoutes(r)
	tokenH.RegisterTriggerRoutes(r)

	createMin := middleware.NewRateLimiter(
		rdb.Client,
		middleware.RateLimitConfig{
			Limit: middleware.PerMinute(
				cfg.RateLimit.CreateMinRate,
				cfg.RateLimit.CreateMinBurst,
			),
			KeyFunc: keyByCreateMin,
		},
	).Handler
	createHour := middleware.NewRateLimiter(
		rdb.Client,
		middleware.RateLimitConfig{
			Limit: middleware.PerHour(
				cfg.RateLimit.CreateHourRate,
				cfg.RateLimit.CreateHourBurst,
			),
			KeyFunc: keyByCreateHour,
		},
	).Handler

	r.Route("/api", func(api chi.Router) {
		api.Use(middleware.Deadline(cfg.Server.RequestTimeout))
		api.Use(middleware.CORS(cfg.CORS))
		api.Use(
			middleware.NewRateLimiter(rdb.Client, middleware.RateLimitConfig{
				Limit: middleware.PerWindow(
					cfg.RateLimit.Window,
					cfg.RateLimit.Requests,
					cfg.RateLimit.Burst,
				),
				KeyFunc: middleware.KeyByIP,
			}).Handler,
		)
		api.Get("/tokens/types", tokenH.GetTypes)
		api.With(
			createMin,
			createHour,
			middleware.TurnstileVerify(verifier),
		).Post("/tokens", tokenH.CreateToken)
		tokenH.RegisterManageRoutes(api)
		mountAdminRoutes(api, cfg, logger, adminH)
	})

	return srv
}

func mountAdminRoutes(
	api chi.Router,
	cfg *config.Config,
	logger *slog.Logger,
	adminH *admin.Handler,
) {
	if cfg.Operator.Token == "" {
		logger.Warn("operator admin endpoints disabled",
			"reason", "OPERATOR_TOKEN unset")
		return
	}
	api.Route("/admin", func(adm chi.Router) {
		adm.Use(middleware.OperatorBearer(cfg.Operator.Token))
		adminH.RegisterRoutes(adm)
	})
}

func keyByCreateMin(r *http.Request) string {
	return "ratelimit:create:min:" + middleware.ClientNetwork(r)
}

func keyByCreateHour(r *http.Request) string {
	return "ratelimit:create:hour:" + middleware.ClientNetwork(r)
}

func stopServing(
	cfg *config.Config,
	logger *slog.Logger,
	srv *server.Server,
) error {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		drainDelay+cfg.Server.ShutdownTimeout,
	)
	defer cancel()
	if err := srv.Shutdown(ctx, drainDelay); err != nil {
		logger.Error("server shutdown error", "error", err)
		return fmt.Errorf("server shutdown: %w", err)
	}
	return nil
}

func drainAndClose(
	cfg *config.Config,
	logger *slog.Logger,
	background *sync.WaitGroup,
	notifySvc *notify.Service,
	spool *core.Spool,
	telemetry *core.Telemetry,
	rdb *core.Redis,
	db *core.Database,
) error {
	logger.Info("waiting for background work")
	background.Wait()

	logger.Info("waiting for the last hits and their alerts")
	lastCtx, lastCancel := context.WithTimeout(
		context.Background(),
		cfg.Server.ShutdownTimeout,
	)
	defer lastCancel()
	spool.Settle(lastCtx)
	if err := notifySvc.Shutdown(lastCtx); err != nil {
		logger.Warn("no more time for hits and alerts", "error", err)
	}
	spool.Shutdown(lastCtx)

	var errs []error
	if telemetry != nil {
		flushCtx, flushCancel := context.WithTimeout(
			context.Background(),
			telemetryFlushTimeout,
		)
		defer flushCancel()
		if err := telemetry.Shutdown(flushCtx); err != nil {
			logger.Error("telemetry shutdown error", "error", err)
			errs = append(errs, fmt.Errorf("telemetry shutdown: %w", err))
		}
	}
	if err := rdb.Close(); err != nil {
		logger.Error("redis close error", "error", err)
		errs = append(errs, fmt.Errorf("redis close: %w", err))
	}
	if err := db.Close(); err != nil {
		logger.Error("database close error", "error", err)
		errs = append(errs, fmt.Errorf("database close: %w", err))
	}

	logger.Info("application stopped")
	return errors.Join(errs...)
}

func initTelemetry(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
) *core.Telemetry {
	if !cfg.Otel.Enabled {
		return nil
	}
	t, err := core.NewTelemetry(ctx, cfg.Otel, cfg.App)
	if err != nil {
		logger.Warn("telemetry init failed", "error", err)
		return nil
	}
	return t
}

func setupLogger(cfg config.LogConfig) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.Level}
	if cfg.Format == config.LogFormatJSON {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

type registryAdapter struct{ r registry.Registry }

func (a registryAdapter) Get(t token.Type) (token.Generator, bool) {
	g, ok := a.r[t]
	return g, ok
}

type statusWriterAdapter struct {
	repo  *event.Repository
	spool *core.Spool
}

func (s *statusWriterAdapter) UpdateNotifyStatus(
	ctx context.Context,
	evt *event.Event,
	status event.NotifyStatus,
	sentAt *time.Time,
) error {
	return s.spool.Write(ctx, core.Write{
		TokenID:  evt.TokenID,
		SourceIP: evt.SourceIP,
		What:     "alert is " + string(status),
		InTurn:   true,
		Do: func(ctx context.Context) error {
			return s.repo.UpdateNotifyStatus(ctx, evt, status, sentAt)
		},
	})
}

type fingerprintStore interface {
	AttachFingerprint(
		ctx context.Context,
		tokenID, sourceIP string,
		fingerprint json.RawMessage,
		sentAt time.Time,
		window time.Duration,
	) error
}

type fingerprintRecorderAdapter struct {
	repo   fingerprintStore
	spool  *core.Spool
	window time.Duration
}

func (f *fingerprintRecorderAdapter) AttachFingerprint(
	ctx context.Context,
	tokenID, sourceIP string,
	fingerprint json.RawMessage,
) error {
	sentAt := time.Now()
	return f.spool.Write(ctx, core.Write{
		TokenID:  tokenID,
		SourceIP: sourceIP,
		What:     "fingerprint",
		InTurn:   true,
		Do: func(ctx context.Context) error {
			return f.repo.AttachFingerprint(
				ctx,
				tokenID,
				sourceIP,
				fingerprint,
				sentAt,
				f.window,
			)
		},
	})
}
