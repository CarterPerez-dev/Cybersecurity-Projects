/*
©AngelaMos | 2026
main_test.go

Tests for the parts of main.go that need no database

offline takes the place of http.DefaultTransport. It keeps every request and
lets it fail, so nothing is downloaded. The router gets a database that nobody
can reach, because the log has the most to say when something fails, or one that
takes connections and never answers.

Tests:
  Without an account the first request goes to DB-IP
  With a MaxMind account it goes to MaxMind and carries the credentials
  The backend does not start without the port of the MySQL decoy
  No line of the log has the ID that opens the manage page
  A type that these settings leave no room for is disabled, with the reason
  Every route answers in time while the database hangs
  The outcome of an alert and a fingerprint wait for the event they belong to,
    and the fingerprint keeps the time at which it came
  A shutdown gives the hits that are not stored yet a last chance, and sends the
    alerts that only come out of that, but ends in time

Connects to:
  main.go - the code under test
  config.go - Load() reads the settings that a test puts into the environment
  testredis.go - has the Redis for the rate limits
  silent_postgres.go - is the database that hangs
  integration_test.go - tests the same router with a database
*/

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/admin"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/geoip"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testredis"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

const (
	shippedConfig   = "../../config.yaml"
	unreachable     = "127.0.0.1:1"
	unreachablePSQL = "postgres://canary@" + unreachable + "/canary"
	manageID        = "9b1d2c8a-1d23-4567-89ab-cdef01234567"
	operatorToken   = "operator-token"
)

type offline struct{ requests []*http.Request }

func (o *offline) RoundTrip(req *http.Request) (*http.Response, error) {
	o.requests = append(o.requests, req)
	return nil, errors.New("network is unreachable")
}

func firstDownload(t *testing.T, cfg config.GeoIPConfig) *http.Request {
	t.Helper()
	network, before := &offline{}, http.DefaultTransport
	http.DefaultTransport = network
	t.Cleanup(func() { http.DefaultTransport = before })
	cfg.Dir = t.TempDir()

	synctest.Test(t, func(t *testing.T) {
		var background sync.WaitGroup
		ctx, stop := context.WithCancel(t.Context())
		_, closeGeo := startGeoIP(
			ctx,
			&config.Config{GeoIP: cfg},
			slog.New(slog.DiscardHandler),
			&background,
		)
		synctest.Wait()
		stop()
		background.Wait()
		closeGeo()
	})
	require.NotEmpty(t, network.requests, "nothing was downloaded")
	return network.requests[0]
}

func TestStartGeoIP_GetsTheDatabasesWithoutAnyAccount(t *testing.T) {
	require.Equal(
		t,
		"download.db-ip.com",
		firstDownload(t, config.GeoIPConfig{}).URL.Host,
	)
}

func TestStartGeoIP_UsesTheConfiguredMaxMindAccount(t *testing.T) {
	req := firstDownload(t, config.GeoIPConfig{
		MaxMindAccountID: "1234", MaxMindLicenseKey: "k_e=y",
	})

	require.Equal(t, "download.maxmind.com", req.URL.Host)
	accountID, licenseKey, _ := req.BasicAuth()
	require.Equal(t, "1234", accountID)
	require.Equal(t, "k_e=y", licenseKey)
}

func TestRun_NeedsThePortOfTheDecoy(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	previous := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		middleware.ClearTrustedProxyCIDRs()
		require.NoError(t, taken.Close())
	})
	t.Setenv("DATABASE_URL", unreachablePSQL)
	t.Setenv("REDIS_URL", "redis://"+unreachable)
	t.Setenv("MYSQL_FAKE_ENABLED", "true")
	t.Setenv("MYSQL_FAKE_ADDR", taken.Addr().String())

	err = run(shippedConfig)

	require.ErrorContains(t, err, "mysql: listen on "+taken.Addr().String())
}

func loadConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("DATABASE_URL", unreachablePSQL)
	t.Setenv("REDIS_URL", "redis://"+unreachable)
	t.Setenv("OPERATOR_TOKEN", operatorToken)
	cfg, err := config.Load(shippedConfig)
	require.NoError(t, err)
	return cfg
}

func startBackend(
	cfg *config.Config,
	logger *slog.Logger,
	rdb *core.Redis,
) (router http.Handler, stop func(context.Context) error) {
	db := &core.Database{DB: sqlx.MustOpen("pgx", cfg.Database.URL)}
	tokenRepo := token.NewRepository(db.DB)
	eventRepo := event.NewRepository(db.DB)
	whSender := newWebhookSender(cfg)
	spool := core.NewSpool(logger)
	notifySvc, eventSvc := buildEventStack(
		cfg, logger, eventRepo, tokenRepo, spool, rdb, &geoip.Service{},
		whSender,
	)
	tokenSvc, verifier, healthH, tokenH := buildHTTPDeps(
		cfg, logger, db, rdb, eventRepo, tokenRepo, spool, eventSvc, whSender,
	)
	adminH := admin.NewHandler(tokenRepo, eventRepo, tokenSvc, logger)
	srv := mountRouter(cfg, logger, rdb, healthH, tokenH, adminH, verifier)
	return srv.Router(), func(ctx context.Context) error {
		err := notifySvc.Shutdown(ctx)
		spool.Shutdown(ctx)
		return errors.Join(err, db.Close())
	}
}

func TestAdapters_WaitForTheEventOfTheSameVisit(t *testing.T) {
	url := testutil.SilentPostgres(t)
	synctest.Test(t, func(t *testing.T) {
		db := sqlx.MustOpen("pgx", url)
		repo := event.NewRepository(db)
		spool := core.NewSpool(slog.New(slog.DiscardHandler))
		evt := &event.Event{TokenID: "abcdef012345", SourceIP: "203.0.113.9"}
		spool.Keep(core.Write{
			TokenID:  evt.TokenID,
			SourceIP: evt.SourceIP,
			Do: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
		})
		outcomes := &statusWriterAdapter{repo: repo, spool: spool}
		fingerprints := &fingerprintRecorderAdapter{repo: repo, spool: spool}
		ctx, over := context.WithTimeout(t.Context(), time.Minute)
		start := time.Now()

		require.NoError(t, outcomes.UpdateNotifyStatus(
			ctx, evt, event.NotifySent, &start,
		))
		require.NoError(t, fingerprints.AttachFingerprint(
			ctx, evt.TokenID, evt.SourceIP, []byte(`{}`),
		))

		require.Zero(t, time.Since(start),
			"there is nothing to change before the event is stored")
		over()
		spool.Shutdown(ctx)
		require.NoError(t, db.Close())
	})
}

type fingerprintLog struct{ sentAt time.Time }

func (l *fingerprintLog) AttachFingerprint(
	_ context.Context,
	_, _ string,
	_ json.RawMessage,
	sentAt time.Time,
	_ time.Duration,
) error {
	l.sentAt = sentAt
	return nil
}

func TestFingerprintRecorder_KeepsTheTimeWhileTheEventIsNotStored(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		const visitor, outage = "203.0.113.9", time.Hour
		came := time.Now()
		spool := core.NewSpool(slog.New(slog.DiscardHandler))
		spool.Keep(core.Write{SourceIP: visitor, Do: func(
			context.Context,
		) error {
			if time.Since(came) < outage {
				return context.DeadlineExceeded
			}
			return nil
		}})
		store := &fingerprintLog{}
		recorder := &fingerprintRecorderAdapter{repo: store, spool: spool}

		require.NoError(t, recorder.AttachFingerprint(
			t.Context(), "", visitor, []byte(`{}`),
		))
		spool.Shutdown(t.Context())

		require.GreaterOrEqual(t, time.Since(came), outage)
		require.WithinDuration(t, came, store.sentAt, 0,
			"later on, it would look for a visit that has just been")
	})
}

const (
	comesBackAfter = 10 * time.Second
	testChannel    = "telegram"
)

func drain(
	t *testing.T,
	cfg *config.Config,
	notifySvc *notify.Service,
	spool *core.Spool,
) {
	t.Helper()
	require.NoError(t, drainAndClose(
		cfg, slog.New(slog.DiscardHandler), &sync.WaitGroup{},
		notifySvc, spool, nil,
		&core.Redis{Client: redis.NewClient(
			&redis.Options{Addr: unreachable},
		)},
		&core.Database{DB: sqlx.MustOpen("pgx", cfg.Database.URL)},
	))
}

func TestDrainAndClose_GivesPostgresALastChance(t *testing.T) {
	cfg := loadConfig(t)
	synctest.Test(t, func(t *testing.T) {
		spool := core.NewSpool(slog.New(slog.DiscardHandler))
		back := time.Now().Add(comesBackAfter)
		var stored atomic.Bool
		spool.Keep(core.Write{Do: func(context.Context) error {
			if time.Now().Before(back) {
				return context.DeadlineExceeded
			}
			stored.Store(true)
			return nil
		}})

		drain(t, cfg, notify.NewService(nil), spool)

		require.True(t, stored.Load())
		require.Less(t, time.Since(back), cfg.Server.ShutdownTimeout)
	})
}

type takesEverything struct{ outcome event.NotifyStatus }

func (*takesEverything) Insert(context.Context, *event.Event) error {
	return nil
}

func (*takesEverything) PruneToLimit(context.Context, int) (int64, error) {
	return 0, nil
}

func (e *takesEverything) UpdateNotifyStatus(
	_ context.Context,
	_ *event.Event,
	status event.NotifyStatus,
	_ *time.Time,
) error {
	e.outcome = status
	return nil
}

func (*takesEverything) Channel() string { return testChannel }

func (*takesEverything) Send(
	context.Context,
	event.NotifyInfo,
	*event.Event,
) error {
	return nil
}

func TestDrainAndClose_AlertsForAHitThatIsFoundAtTheLastMoment(
	t *testing.T,
) {
	cfg := loadConfig(t)
	synctest.Test(t, func(t *testing.T) {
		logger := slog.New(slog.DiscardHandler)
		spool, outside := core.NewSpool(logger), &takesEverything{}
		notifySvc := notify.NewService(outside, notify.WithLogger(logger))
		notifySvc.Register(outside)
		eventSvc := event.NewService(
			outside, nil, nil, notifySvc,
			event.ServiceConfig{Logger: logger, Spool: spool},
		)
		back := time.Now().Add(comesBackAfter)
		eventSvc.RecordLater("abcdef012345", "203.0.113.9", time.Now(), func(
			context.Context,
		) (event.NotifyInfo, *event.Event, error) {
			if time.Now().Before(back) {
				return event.NotifyInfo{}, nil, context.DeadlineExceeded
			}
			return event.NotifyInfo{AlertChannel: testChannel},
				&event.Event{}, nil
		})

		drain(t, cfg, notifySvc, spool)

		require.Equal(t, event.NotifySent, outside.outcome)
		require.Less(t, time.Since(back), cfg.Server.ShutdownTimeout)
	})
}

type takesNothing struct{}

func (takesNothing) hang(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (n takesNothing) UpdateNotifyStatus(
	ctx context.Context,
	_ *event.Event,
	_ event.NotifyStatus,
	_ *time.Time,
) error {
	return n.hang(ctx)
}

func (takesNothing) Channel() string { return testChannel }

func (n takesNothing) Send(
	ctx context.Context,
	_ event.NotifyInfo,
	_ *event.Event,
) error {
	return n.hang(ctx)
}

func TestDrainAndClose_EndsInTimeWhileNobodyAnswers(t *testing.T) {
	const oneMoreWrite = 5 * time.Second
	cfg := loadConfig(t)
	synctest.Test(t, func(t *testing.T) {
		logger := slog.New(slog.DiscardHandler)
		spool, outside := core.NewSpool(logger), takesNothing{}
		notifySvc := notify.NewService(outside, notify.WithLogger(logger))
		notifySvc.Register(outside)
		spool.Keep(core.Write{Do: outside.hang})
		notifySvc.Notify(
			event.NotifyInfo{AlertChannel: testChannel},
			&event.Event{HitID: "stored"},
		)
		start := time.Now()

		drain(t, cfg, notifySvc, spool)

		require.Equal(
			t, cfg.Server.ShutdownTimeout+oneMoreWrite, time.Since(start),
			"stop_grace_period in compose.yml has to be longer in all",
		)
	})
}

func TestRouter_KeepsTheManageIDOutOfTheLog(t *testing.T) {
	var log bytes.Buffer
	rdb, _ := testredis.Start(t)
	router, stop := startBackend(
		loadConfig(t),
		slog.New(slog.NewTextHandler(
			&log, &slog.HandlerOptions{Level: slog.LevelDebug},
		)),
		rdb,
	)
	t.Cleanup(func() { require.NoError(t, stop(context.Background())) })
	for request, status := range map[string]int{
		"GET /api/m/" + manageID:              http.StatusServiceUnavailable,
		"DELETE /api/m/" + manageID:           http.StatusServiceUnavailable,
		"GET //api//m/" + manageID + "/":      http.StatusServiceUnavailable,
		"PUT /api/m/" + manageID:              http.StatusMethodNotAllowed,
		"GET /api/m/" + manageID + "/events":  http.StatusNotFound,
		"GET /m/" + manageID:                  http.StatusNotFound,
		"GET /api/tokens/types?m=" + manageID: http.StatusOK,
	} {
		t.Run(request, func(t *testing.T) {
			log.Reset()
			method, target, _ := strings.Cut(request, " ")
			w := httptest.NewRecorder()

			router.ServeHTTP(w, httptest.NewRequest(method, target, nil))

			require.Equal(t, status, w.Code)
			require.Contains(t, log.String(), "method="+method)
			require.NotContains(t, log.String(), manageID)
		})
	}
}

func TestRouter_OffersOnlyTheTypesItCanMake(t *testing.T) {
	const longBaseURL = "https://canary-tokens.security.internal-services." +
		"example-corporation.com"
	for name, tc := range map[string]struct {
		baseURL, mysqlEnabled string
		reasons               map[token.Type]string
	}{
		"all of them": {"https://canary.example.com", "true", nil},
		"no decoy": {
			"https://canary.example.com", "false",
			map[token.Type]string{token.TypeMySQL: "MYSQL_FAKE_ENABLED"},
		},
		"no room in the PDF": {
			longBaseURL, "true",
			map[token.Type]string{token.TypePDF: "PUBLIC_BASE_URL"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PUBLIC_BASE_URL", tc.baseURL)
			t.Setenv("MYSQL_FAKE_ENABLED", tc.mysqlEnabled)
			rdb, _ := testredis.Start(t)
			var log bytes.Buffer
			router, stop := startBackend(
				loadConfig(t), slog.New(slog.NewTextHandler(&log, nil)), rdb,
			)
			defer func() { require.NoError(t, stop(t.Context())) }()
			require.Equal(
				t,
				len(tc.reasons),
				strings.Count(log.String(), "type disabled"),
			)
			for disabled, reason := range tc.reasons {
				require.Regexp(
					t, "type disabled.+type="+string(disabled)+" .+"+reason,
					log.String(),
				)
			}
			w := httptest.NewRecorder()

			router.ServeHTTP(w, httptest.NewRequest(
				http.MethodGet, "/api/tokens/types", nil,
			))

			var answer struct {
				Data []token.TypeDescriptor `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
			require.Len(t, answer.Data, 7)
			for _, offered := range answer.Data {
				reason, isDisabled := tc.reasons[offered.Type]
				require.Equal(t, !isDisabled, offered.Enabled, offered.Type)
				require.Contains(t, offered.DisabledReason, reason)
				if !isDisabled {
					require.Empty(t, offered.DisabledReason)
					continue
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest(
					http.MethodPost, "/api/tokens", strings.NewReader(
						`{"type":"`+string(offered.Type)+`",`+
							`"alert_channel":"telegram",`+
							`"telegram_bot":"1:A","telegram_chat":"2"}`,
					),
				))
				require.Equal(t, http.StatusBadRequest, w.Code)
				require.Contains(t, w.Body.String(), reason)
			}
		})
	}
}

func TestRouter_AnswersInTimeWhileTheDatabaseHangs(t *testing.T) {
	const (
		forTheAPI = 12 * time.Second
		forAHit   = 5 * time.Second
		forAPing  = 5 * time.Second

		aWebBug = `{"type":"webbug","alert_channel":"telegram",
			"telegram_bot":"1:A","telegram_chat":"2"}`
	)
	type answer struct {
		status int
		after  time.Duration
	}
	cfg := loadConfig(t)
	cfg.Database.URL = testutil.SilentPostgres(t)
	rdb, _ := testredis.Start(t)
	require.NoError(t, rdb.Close())
	synctest.Test(t, func(t *testing.T) {
		router, stop := startBackend(cfg, slog.New(slog.DiscardHandler), rdb)
		for _, tc := range []struct {
			request, body string
			want          answer
		}{
			{"GET /api/tokens/types", "", answer{http.StatusOK, 0}},
			{
				"POST /api/tokens", aWebBug,
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"GET /api/m/" + manageID, "",
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"DELETE /api/m/" + manageID, "",
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"GET /api/admin/stats", "",
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"GET /api/admin/tokens", "",
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"POST /api/admin/tokens/abcdef012345/disable", "",
				answer{http.StatusServiceUnavailable, forTheAPI},
			},
			{
				"GET /readyz", "",
				answer{http.StatusServiceUnavailable, forAPing},
			},
			{"GET /c/abcdef012345", "", answer{http.StatusOK, forAHit}},
			{
				"GET /k/abcdef012345/api", "",
				answer{http.StatusForbidden, forAHit},
			},
		} {
			method, target, _ := strings.Cut(tc.request, " ")
			req := httptest.NewRequest(
				method, target, strings.NewReader(tc.body),
			)
			req.Header.Set("Authorization", "Bearer "+operatorToken)
			w := httptest.NewRecorder()
			start := time.Now()

			router.ServeHTTP(w, req)

			require.Equal(
				t, tc.want, answer{w.Code, time.Since(start)}, tc.request,
			)
		}
		over, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, stop(over), context.Canceled)
	})
}
