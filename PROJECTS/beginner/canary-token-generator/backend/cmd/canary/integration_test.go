//go:build integration

/*
©AngelaMos | 2026
integration_test.go

Tests for the whole backend, as intruders and the operator use it

bootStack connects the parts with the functions of main.go, on a Postgres in a
container, miniredis and a stub of the Telegram API. The GeoIP loop gets a
context that has already ended, so that it stops at once and no test downloads a
database.

Tests:
  A hit counts with any bytes, method or path, even if the client hangs up
  A forged or broken forwarding header does not hide the client's address
  Unstorable values and unusable webhook URLs are refused with a 400
  The link in an alert cannot delete, and a disabled token alerts nobody
  Rate limits count per client network, and health checks are not traced
  A shutdown still delivers and stores what is under way
  While a table is locked, the API answers 503, and a hit is stored once the
    lock is gone

Connects to:
  main.go - the code under test
  postgres.go - NewTestDB() starts the container
*/

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/admin"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testredis"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

const (
	intgBaseURL       = "https://canary.example.com"
	intgOperatorToken = "integration-operator-token"
	intgClientIP      = "203.0.113.9"
	intgCreatorIP     = "198.51.100.200"
	intgWaitFor       = 3 * time.Second
	intgTick          = 10 * time.Millisecond
	intgSettle        = 200 * time.Millisecond
	intgWideBudget    = 1000
	intgEventPage     = 500
)

type telegramStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
	status int
	delay  time.Duration
	texts  []string
}

func newTelegramStub(t *testing.T) *telegramStub {
	t.Helper()
	stub := &telegramStub{status: http.StatusOK}
	stub.srv = httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			time.Sleep(stub.delay)
			if stub.status == http.StatusOK {
				stub.texts = append(stub.texts, body["text"])
			}
			w.WriteHeader(stub.status)
		}),
	)
	t.Cleanup(stub.srv.Close)
	return stub
}

func (s *telegramStub) respondWith(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func (s *telegramStub) alerts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

type intgStack struct {
	cfg       *config.Config
	logs      *logBuffer
	logger    *slog.Logger
	srv       *httptest.Server
	telegram  *telegramStub
	db        *core.Database
	rdb       *core.Redis
	redis     *testredis.Server
	eventRepo *event.Repository
	eventSvc  *event.Service
	tokenSvc  *token.Service
	notifySvc *notify.Service
	spool     *core.Spool
}

func intgConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://unused")
	t.Setenv("REDIS_URL", "redis://unused")
	t.Setenv("PUBLIC_BASE_URL", intgBaseURL)
	t.Setenv("OPERATOR_TOKEN", intgOperatorToken)
	t.Setenv("APP_ENVIRONMENT", "production")
	cfg, err := config.Load("../../config.yaml")
	require.NoError(t, err)
	return cfg
}

func bootStack(t *testing.T, tweak func(*config.Config)) *intgStack {
	t.Helper()

	cfg := intgConfig(t)
	telegram := newTelegramStub(t)
	cfg.Notify.TelegramAPIBase = telegram.srv.URL
	cfg.Notify.InitialInterval = 5 * time.Millisecond
	cfg.RateLimit.Burst = intgWideBudget
	cfg.RateLimit.CreateMinBurst = intgWideBudget
	cfg.RateLimit.CreateHourBurst = intgWideBudget
	if tweak != nil {
		tweak(cfg)
	}

	logs := &logBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	require.NoError(
		t,
		middleware.SetTrustedProxyCIDRs(cfg.Server.TrustedProxyCIDRs),
	)
	t.Cleanup(middleware.ClearTrustedProxyCIDRs)

	db := &core.Database{DB: sqlx.NewDb(testutil.NewTestDB(t), "pgx")}
	rdb, mr := testredis.Start(t)

	tokenRepo := token.NewRepository(db.DB)
	eventRepo := event.NewRepository(db.DB)
	var updates sync.WaitGroup
	over, cancel := context.WithCancel(context.Background())
	cancel()
	geo, closeGeo := startGeoIP(over, cfg, logger, &updates)
	updates.Wait()
	t.Cleanup(closeGeo)
	whSender := newWebhookSender(cfg)
	spool := core.NewSpool(logger)
	notifySvc, eventSvc := buildEventStack(
		cfg, logger, eventRepo, tokenRepo, spool, rdb, geo, whSender,
	)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), intgWaitFor)
		defer cancel()
		if err := notifySvc.Shutdown(ctx); err != nil {
			t.Logf("notify shutdown: %v", err)
		}
		spool.Shutdown(ctx)
	})
	tokenSvc, verifier, healthH, tokenH := buildHTTPDeps(
		cfg, logger, db, rdb, eventRepo, tokenRepo, spool, eventSvc, whSender,
	)
	adminH := admin.NewHandler(tokenRepo, eventRepo, tokenSvc, logger)
	router := mountRouter(
		cfg, logger, rdb, healthH, tokenH, adminH, verifier,
	).Router()

	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	return &intgStack{
		cfg:       cfg,
		logs:      logs,
		logger:    logger,
		srv:       srv,
		telegram:  telegram,
		db:        db,
		rdb:       rdb,
		redis:     mr,
		eventRepo: eventRepo,
		eventSvc:  eventSvc,
		tokenSvc:  tokenSvc,
		notifySvc: notifySvc,
		spool:     spool,
	}
}

func (s *intgStack) do(
	t *testing.T,
	method, path, body string,
	headers map[string]string,
) (status int, respBody string) {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(),
		method,
		s.srv.URL+path,
		strings.NewReader(body),
	)
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode, string(raw)
}

func (s *intgStack) sendRaw(t *testing.T, path string, headers ...string) int {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.srv.URL, "http://"))
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(intgWaitFor)))
	_, err = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: x\r\n"+
		strings.Join(headers, "\r\n")+"\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, conn.Close())
	return resp.StatusCode
}

func fromClient(forwardedFor string) map[string]string {
	return map[string]string{
		"X-Forwarded-For": forwardedFor,
		"User-Agent":      "integration/1.0",
	}
}

type mintedToken struct {
	ID         string             `json:"id"`
	ManageID   string             `json:"manage_id"`
	TriggerURL string             `json:"trigger_url"`
	Artifact   token.ArtifactJSON `json:"-"`
}

func createBody(kind string) string {
	metadata := `{}`
	if kind == "slowredirect" {
		metadata = `{"destination_url":"https://example.com/out"}`
	}
	return fmt.Sprintf(
		`{"type":%q,"memo":"integration","alert_channel":"telegram",`+
			`"telegram_bot":"111:AAA","telegram_chat":"42","metadata":%s}`,
		kind, metadata,
	)
}

func (s *intgStack) mint(t *testing.T, kind string) mintedToken {
	t.Helper()
	status, body := s.do(
		t,
		http.MethodPost,
		"/api/tokens",
		createBody(kind),
		fromClient(intgCreatorIP),
	)
	require.Equal(t, http.StatusCreated, status, body)
	var out struct {
		Data struct {
			Token    mintedToken        `json:"token"`
			Artifact token.ArtifactJSON `json:"artifact"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &out))
	out.Data.Token.Artifact = out.Data.Artifact
	return out.Data.Token
}

func (s *intgStack) events(t *testing.T, tokenID string) []event.Event {
	t.Helper()
	list, err := s.eventRepo.ListByToken(
		context.Background(),
		tokenID,
		event.ListOptions{Limit: intgEventPage},
	)
	require.NoError(t, err)
	return list.Events
}

func (s *intgStack) requireOneEventAndOneAlert(t *testing.T, tokenID string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return len(s.telegram.alerts()) > 0
	}, intgWaitFor, intgTick, "the hit must reach the alert channel")
	require.Len(t, s.telegram.alerts(), 1)
	require.Len(t, s.events(t, tokenID), 1)
}

func (s *intgStack) setEnabled(t *testing.T, tokenID, action string) {
	t.Helper()
	status, body := s.do(
		t,
		http.MethodPost,
		"/api/admin/tokens/"+tokenID+"/"+action,
		"",
		map[string]string{"Authorization": "Bearer " + intgOperatorToken},
	)
	require.Equal(t, http.StatusNoContent, status, body)
}

func TestIntegration_UnstorableHeaderBytesStillRecordAndAlert(t *testing.T) {
	cases := []struct {
		name    string
		headers []string
	}{
		{
			"non-UTF-8 User-Agent",
			[]string{
				"User-Agent: curl\xff",
				"X-Forwarded-For: " + intgClientIP,
			},
		},
		{
			"non-UTF-8 Referer",
			[]string{
				"User-Agent: curl/8",
				"Referer: https://intranet/caf\xe9",
				"X-Forwarded-For: " + intgClientIP,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := bootStack(t, nil)
			tok := s.mint(t, "webbug")

			status := s.sendRaw(t, "/c/"+tok.ID, tc.headers...)

			require.Equal(t, http.StatusOK, status)
			s.requireOneEventAndOneAlert(t, tok.ID)
		})
	}
}

func TestIntegration_KubeconfigPathWithNULIsRecorded(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "kubeconfig")

	status := s.sendRaw(
		t,
		"/k/"+tok.ID+"/api/%00",
		"User-Agent: kubectl",
		"X-Forwarded-For: "+intgClientIP,
	)

	require.Equal(t, http.StatusForbidden, status)
	s.requireOneEventAndOneAlert(t, tok.ID)
}

func oversizedText(t *testing.T) string {
	t.Helper()
	const bytesThatFitThroughNginx = 14_600
	raw := make([]byte, bytesThatFitThroughNginx/2)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return hex.EncodeToString(raw)
}

func TestIntegration_LongRequestsCannotBloatTheEventsTable(t *testing.T) {
	const (
		hits           = 50
		maxBytesPerHit = 10 * 1024
	)
	for kind, prefix := range map[string]string{
		"webbug":     "/c/",
		"envfile":    "/c/",
		"kubeconfig": "/k/",
	} {
		t.Run(kind, func(t *testing.T) {
			s := bootStack(t, nil)
			tok := s.mint(t, kind)

			for range hits {
				path := prefix + tok.ID + "/" + oversizedText(t) +
					"?q=" + oversizedText(t)
				s.do(t, http.MethodGet, path, "", map[string]string{
					"X-Forwarded-For": intgClientIP,
					"User-Agent":      oversizedText(t),
					"Referer":         oversizedText(t),
				})
			}

			require.Len(t, s.events(t, tok.ID), hits)
			var stored int
			require.NoError(t, s.db.DB.Get(
				&stored, `SELECT pg_total_relation_size('events')`,
			))
			require.Less(t, stored/hits, maxBytesPerHit)
		})
	}
}

func TestIntegration_EventsNameTheNetworkTheyCameFrom(t *testing.T) {
	const telstraIP = "1.128.0.9"
	dir := t.TempDir()
	networks, err := os.ReadFile(
		"../../internal/geoip/testdata/GeoLite2-ASN-Test.mmdb",
	)
	require.NoError(t, err)
	require.NoError(t, os.CopyFS(dir, fstest.MapFS{
		"dbip-asn-lite-2026-12.mmdb": {Data: networks},
	}))
	s := bootStack(t, func(c *config.Config) { c.GeoIP.Dir = dir })
	tok := s.mint(t, "webbug")

	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(telstraIP))

	_, body := s.do(t, http.MethodGet, "/api/m/"+tok.ManageID, "", nil)
	require.Contains(
		t,
		body,
		`"asn":1221,"asn_org":"Telstra Pty Ltd","source":"dbip"`,
	)
}

func TestIntegration_ForwardedGarbageFallsBackToAKnownAddress(t *testing.T) {
	cases := []struct {
		name    string
		headers []string
	}{
		{
			"word before the client address",
			[]string{"X-Forwarded-For: unknown, " + intgClientIP},
		},
		{
			"address with a port",
			[]string{"X-Forwarded-For: " + intgClientIP + ":4711"},
		},
		{
			"CF-Connecting-IP that is not an address",
			[]string{
				"CF-Connecting-IP: x",
				"X-Forwarded-For: " + intgClientIP,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := bootStack(t, nil)
			tok := s.mint(t, "webbug")

			status := s.sendRaw(t, "/c/"+tok.ID, tc.headers...)

			require.Equal(t, http.StatusOK, status)
			s.requireOneEventAndOneAlert(t, tok.ID)
			require.Equal(t, intgClientIP, s.events(t, tok.ID)[0].SourceIP)
		})
	}
}

func TestIntegration_TokenCreationSurvivesForwardedGarbage(t *testing.T) {
	s := bootStack(t, nil)
	status, body := s.do(
		t,
		http.MethodPost,
		"/api/tokens",
		createBody("webbug"),
		fromClient("unknown, "+intgClientIP),
	)
	require.Equal(t, http.StatusCreated, status, body)
}

func TestIntegration_ValuesPostgresCannotStoreAreABadRequest(t *testing.T) {
	s := bootStack(t, nil)
	for name, fields := range map[string]string{
		"NUL in memo":          `"memo":"a\u0000b"`,
		"NUL in filename":      `"filename":"a\u0000b"`,
		"NUL in telegram_bot":  `"telegram_bot":"1:A\u0000"`,
		"NUL in telegram_chat": `"telegram_chat":"4\u00002"`,
		"blank telegram_bot":   `"telegram_bot":" "`,
		"blank telegram_chat":  `"telegram_chat":"\t"`,
		"NUL in metadata":      `"metadata":{"k":"a\u0000b"}`,
		"half a surrogate":     `"metadata":{"k":"\ud800"}`,
		"non-UTF-8 metadata":   `"metadata":{"k":"` + "\xff" + `"}`,
		"overflowing number":   `"metadata":{"k":1e400000}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, body := s.do(
				t,
				http.MethodPost,
				"/api/tokens",
				`{"type":"docx","alert_channel":"telegram",`+
					`"telegram_bot":"111:AAA","telegram_chat":"42",`+
					fields+`}`,
				fromClient(intgCreatorIP),
			)

			require.Equal(t, http.StatusBadRequest, status, body)
			require.Contains(t, body, "VALIDATION_ERROR")
			require.NotContains(t, body, "SQLSTATE")
		})
	}
}

func TestIntegration_NullMetadataIsStoredAsAnEmptyObject(t *testing.T) {
	s := bootStack(t, func(c *config.Config) { c.MySQL.Enabled = true })
	for _, kind := range []string{
		"webbug", "docx", "pdf", "kubeconfig", "envfile", "mysql",
	} {
		t.Run(kind, func(t *testing.T) {
			status, body := s.do(
				t,
				http.MethodPost,
				"/api/tokens",
				fmt.Sprintf(
					`{"type":%q,"alert_channel":"telegram",`+
						`"telegram_bot":"111:AAA","telegram_chat":"42",`+
						`"metadata":null}`,
					kind,
				),
				fromClient(intgCreatorIP),
			)

			require.Equal(t, http.StatusCreated, status, body)
			var stored string
			require.NoError(t, s.db.DB.Get(
				&stored,
				`SELECT jsonb_typeof(metadata) FROM tokens WHERE type = $1`,
				kind,
			))
			require.Equal(t, "object", stored)
		})
	}
}

func TestIntegration_ForgedForwardedEntriesDoNotChangeTheSource(t *testing.T) {
	const hits = 5
	s := bootStack(t, nil)
	tok := s.mint(t, "webbug")

	for i := range hits {
		s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(
			fmt.Sprintf("6.6.6.%d, %s", i+1, intgClientIP),
		))
	}
	time.Sleep(intgSettle)

	sources := map[string]int{}
	for _, e := range s.events(t, tok.ID) {
		sources[e.SourceIP]++
	}
	require.Equal(t, map[string]int{intgClientIP: hits}, sources)
	require.Len(t, s.telegram.alerts(), 1,
		"a forged entry must not open a new dedup window")
}

func TestIntegration_ClientThatHangsUpIsStillRecorded(t *testing.T) {
	const hits = 20
	s := bootStack(t, nil)
	tok := s.mint(t, "webbug")

	for i := range hits {
		conn, err := net.Dial("tcp", strings.TrimPrefix(s.srv.URL, "http://"))
		require.NoError(t, err)
		_, err = fmt.Fprintf(
			conn,
			"GET /c/%s HTTP/1.1\r\nHost: x\r\n"+
				"X-Forwarded-For: 203.0.113.%d\r\n\r\n",
			tok.ID, 100+i,
		)
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	}

	require.Eventually(t, func() bool {
		return len(s.events(t, tok.ID)) == hits
	}, intgWaitFor, intgTick,
		"the server had the whole request before the client left")
}

func TestIntegration_FailedDeliveryDoesNotMuteTheSource(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "webbug")
	hit := func() {
		s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))
	}
	newestStatus := func() event.NotifyStatus {
		return s.events(t, tok.ID)[0].NotifyStatus
	}

	s.telegram.respondWith(http.StatusForbidden)
	hit()
	require.Eventually(t, func() bool {
		return newestStatus() == event.NotifyFailed
	}, intgWaitFor, intgTick)

	s.telegram.respondWith(http.StatusOK)
	s.redis.FastForward(time.Minute)
	hit()
	require.Eventually(t, func() bool {
		return newestStatus() == event.NotifySent
	}, intgWaitFor, intgTick, "nobody has been told about this source yet")
	require.Len(t, s.telegram.alerts(), 1)
}

func TestIntegration_LinkInAnAlertOpensTheTokenReadOnly(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "webbug")
	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))
	s.requireOneEventAndOneAlert(t, tok.ID)
	link := regexp.MustCompile(
		regexp.QuoteMeta(intgBaseURL) + `(/m/[0-9a-f-]+)`,
	).FindStringSubmatch(s.telegram.alerts()[0])
	require.NotNil(t, link)
	alertPath, managePath := "/api"+link[1], "/api/m/"+tok.ManageID

	status, page := s.do(t, http.MethodGet, alertPath, "", nil)
	require.Equal(t, http.StatusOK, status, page)
	require.Contains(t, page, intgClientIP)
	require.Contains(t, page, `"can_delete":false`)
	require.NotContains(t, page, tok.ManageID,
		"whoever reads the alerts must not learn the link that deletes")
	status, _ = s.do(t, http.MethodDelete, alertPath, "", nil)
	require.Equal(t, http.StatusNotFound, status)
	require.Len(t, s.events(t, tok.ID), 1)

	_, page = s.do(t, http.MethodGet, managePath, "", nil)
	require.Contains(t, page, `"can_delete":true`)
	status, _ = s.do(t, http.MethodDelete, managePath, "", nil)
	require.Equal(t, http.StatusNoContent, status)
	status, _ = s.do(t, http.MethodGet, alertPath, "", nil)
	require.Equal(t, http.StatusNotFound, status)
}

func TestIntegration_MalformedManageIDIsNotFound(t *testing.T) {
	s := bootStack(t, nil)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		for _, id := range []string{
			"does-not-exist",
			"9b1d",
			"00000000-0000-0000-0000-000000000000",
			"urn:uuid:00000000-0000-0000-0000-000000000000",
		} {
			t.Run(method+" "+id, func(t *testing.T) {
				status, body := s.do(t, method, "/api/m/"+id, "", nil)
				require.Equal(t, http.StatusNotFound, status, body)
			})
		}
	}
}

func TestIntegration_ManagePageReportsAFailedEventQuery(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "webbug")
	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))
	require.Len(t, s.events(t, tok.ID), 1)
	_, err := s.db.DB.ExecContext(
		context.Background(),
		`ALTER TABLE events RENAME TO events_unavailable`,
	)
	require.NoError(t, err)

	status, body := s.do(t, http.MethodGet, "/api/m/"+tok.ManageID, "", nil)

	require.Equal(t, http.StatusInternalServerError, status,
		"an unreadable event log must not look like an empty one: %s", body)
}

func TestIntegration_TriggerURLsFireOnEveryRequestShape(t *testing.T) {
	kinds := map[string]struct {
		prefix, methodKey, pathKey string
		status                     int
	}{
		"envfile": {
			"/c/", "request_method", "request_path", http.StatusOK,
		},
		"kubeconfig": {
			"/k/", "kubectl_method", "kubectl_path", http.StatusForbidden,
		},
	}
	shapes := []struct{ method, subPath string }{
		{http.MethodGet, "/api/v1/series"},
		{http.MethodPost, ""},
		{http.MethodPost, "/api/v1/series"},
		{http.MethodHead, ""},
		{http.MethodPut, ""},
		{"PROPFIND", ""},
		{"LIST", "/v1/secret"},
		{"FOO", "/api"},
	}
	s := bootStack(t, nil)
	for kind, want := range kinds {
		for _, shape := range shapes {
			t.Run(kind+" "+shape.method+shape.subPath, func(t *testing.T) {
				tok := s.mint(t, kind)
				path := want.prefix + tok.ID + shape.subPath

				status, _ := s.do(
					t, shape.method, path, "", fromClient(intgClientIP),
				)

				require.Equal(t, want.status, status)
				events := s.events(t, tok.ID)
				require.Len(t, events, 1)
				var extra map[string]string
				require.NoError(t, json.Unmarshal(events[0].Extra, &extra))
				require.Equal(t, shape.method, extra[want.methodKey])
				require.Equal(t, path, extra[want.pathKey])
			})
		}
	}
	require.Eventually(t, func() bool {
		return len(s.telegram.alerts()) == len(kinds)*len(shapes)
	}, intgWaitFor, intgTick, "every one of these hits is news")
}

func (s *intgStack) postFingerprint(
	t *testing.T,
	tokenID, clientIP, contentType, body string,
) {
	t.Helper()
	headers := fromClient(clientIP)
	headers["Content-Type"] = contentType
	status, _ := s.do(
		t,
		http.MethodPost,
		"/c/"+tokenID+"/fingerprint",
		body,
		headers,
	)
	require.Equal(t, http.StatusNoContent, status,
		"the visitor's network panel must not show a failure")
}

func TestIntegration_SlowRedirectKeepsTheFingerprintWithTheHit(t *testing.T) {
	const fingerprint = `{"timezone":"America/Los_Angeles",` +
		`"screen":{"w":1920,"h":1080}}`
	s := bootStack(t, nil)
	tok := s.mint(t, "slowredirect")

	status, page := s.do(
		t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP),
	)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, page, "example.com")
	s.postFingerprint(
		t, tok.ID, intgClientIP, "application/json", fingerprint,
	)

	events := s.events(t, tok.ID)
	require.Len(t, events, 1)
	require.JSONEq(t, fingerprint, string(events[0].Extra))
}

func TestIntegration_FingerprintMustFitTheHit(t *testing.T) {
	const (
		valid     = `{"timezone":"UTC"}`
		jsonType  = "application/json"
		oversized = 64 * 1024
	)
	s := bootStack(t, nil)
	for name, post := range map[string]struct{ clientIP, contentType, body string }{
		"array":            {intgClientIP, jsonType, `[]`},
		"number":           {intgClientIP, jsonType, `1`},
		"null":             {intgClientIP, jsonType, `null`},
		"string":           {intgClientIP, jsonType, `"x"`},
		"broken JSON":      {intgClientIP, jsonType, `{"timezone":`},
		"other media type": {intgClientIP, "text/plain", valid},
		"another visitor":  {intgCreatorIP, jsonType, valid},
		"more than 8 KB": {
			intgClientIP,
			jsonType,
			`{"junk":"` + strings.Repeat("A", oversized) + `"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			tok := s.mint(t, "slowredirect")
			s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))

			s.postFingerprint(
				t, tok.ID, post.clientIP, post.contentType, post.body,
			)

			events := s.events(t, tok.ID)
			require.Len(t, events, 1)
			require.JSONEq(t, `{}`, string(events[0].Extra))
		})
	}
}

func TestIntegration_FingerprintWithoutAHitChangesNothing(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "slowredirect")

	s.postFingerprint(
		t, tok.ID, intgClientIP, "application/json", `{"timezone":"UTC"}`,
	)

	require.Empty(t, s.events(t, tok.ID))
	require.Empty(t, s.telegram.alerts())
}

func TestIntegration_EachRateLimitFollowsTheClientNetwork(t *testing.T) {
	const (
		attempts = 30
		burst    = 5
	)
	limits := map[string]func(*config.RateLimitConfig){
		"every API call":     func(c *config.RateLimitConfig) { c.Burst = burst },
		"creates per minute": func(c *config.RateLimitConfig) { c.CreateMinBurst = burst },
		"creates per hour":   func(c *config.RateLimitConfig) { c.CreateHourBurst = burst },
	}
	for name, tighten := range limits {
		t.Run(name, func(t *testing.T) {
			s := bootStack(t, func(c *config.Config) { tighten(&c.RateLimit) })
			created := 0
			for i := range attempts {
				status, _ := s.do(
					t,
					http.MethodPost,
					"/api/tokens",
					createBody("webbug"),
					map[string]string{
						"X-Forwarded-For": fmt.Sprintf("2001:db8:0:1::%x", i+1),
						"User-Agent":      fmt.Sprintf("agent-%d", i),
					},
				)
				if status == http.StatusCreated {
					created++
				}
			}
			require.InDelta(t, burst, created, 1)
		})
	}
}

func TestIntegration_RateLimitRefillsOverTheConfiguredWindow(t *testing.T) {
	s := bootStack(t, func(c *config.Config) {
		c.RateLimit.Requests = 1
		c.RateLimit.Burst = 1
		c.RateLimit.Window = time.Hour
	})
	call := func() (int, string) {
		return s.do(
			t,
			http.MethodGet,
			"/api/tokens/types",
			"",
			fromClient(intgClientIP),
		)
	}

	status, _ := call()
	require.Equal(t, http.StatusOK, status)
	status, body := call()

	require.Equal(t, http.StatusTooManyRequests, status)
	require.Regexp(t, `Retry after 3[56]\d\d seconds`, body)
}

func TestIntegration_EveryRequestButHealthChecksIsTraced(t *testing.T) {
	s := bootStack(t, nil)
	previous := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(previous) })
	spans := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(spans),
	))
	tok := s.mint(t, "webbug")

	s.do(t, http.MethodGet, "/healthz", "", nil)
	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))

	names := []string{}
	for _, span := range spans.Ended() {
		names = append(names, span.Name())
		require.Contains(
			t,
			s.logs.String(),
			"trace_id="+span.SpanContext().TraceID().String(),
		)
	}
	require.Equal(t, []string{"POST /api/tokens", "GET /c/{id}"}, names)
}

func webhookBody(url string) string {
	return fmt.Sprintf(
		`{"type":"webbug","memo":"m","alert_channel":"webhook",`+
			`"webhook_url":%q}`,
		url,
	)
}

func TestIntegration_UndeliverableWebhookIsRefusedAtCreation(t *testing.T) {
	s := bootStack(t, nil)
	for _, url := range []string{
		"http://192.168.1.50:5678/webhook/canary",
		"http://127.0.0.1:9/x",
		"ftp://hooks.example.com/x",
		"htps://hooks.example.com/x",
		"https://user:pass@8.8.8.8/x",
		"https://hooks.example.com/100%off",
		"https:///hooks.example.com/x",
	} {
		t.Run(url, func(t *testing.T) {
			status, body := s.do(
				t,
				http.MethodPost,
				"/api/tokens",
				webhookBody(url),
				fromClient(intgClientIP),
			)
			require.Equal(t, http.StatusBadRequest, status, body)
			require.Contains(t, body, "webhook_url")
		})
	}
}

func TestIntegration_PrivateWebhookWorksOnceAllowed(t *testing.T) {
	received := make(chan string, 1)
	receiver := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			received <- r.Method
			w.WriteHeader(http.StatusOK)
		}),
	)
	t.Cleanup(receiver.Close)
	s := bootStack(t, func(c *config.Config) {
		c.Notify.WebhookAllowPrivateHosts = true
	})

	status, body := s.do(
		t,
		http.MethodPost,
		"/api/tokens",
		webhookBody(receiver.URL),
		fromClient(intgCreatorIP),
	)
	require.Equal(t, http.StatusCreated, status, body)
	var out struct {
		Data struct {
			Token mintedToken `json:"token"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &out))
	s.do(
		t,
		http.MethodGet,
		"/c/"+out.Data.Token.ID,
		"",
		fromClient(intgClientIP),
	)

	select {
	case method := <-received:
		require.Equal(t, http.MethodPost, method)
	case <-time.After(intgWaitFor):
		t.Fatal("the private receiver never got the alert")
	}
}

func TestIntegration_MySQLTokenIsRefusedWhileTheListenerIsOff(t *testing.T) {
	s := bootStack(t, nil)
	status, body := s.do(
		t,
		http.MethodPost,
		"/api/tokens",
		createBody("mysql"),
		fromClient(intgClientIP),
	)
	require.Equal(t, http.StatusBadRequest, status, body)
}

func TestIntegration_DisabledTokenRecordsWithoutAlerting(t *testing.T) {
	s := bootStack(t, nil)
	tok := s.mint(t, "envfile")
	s.setEnabled(t, tok.ID, "disable")

	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))
	time.Sleep(intgSettle)

	require.Empty(t, s.telegram.alerts())
	events := s.events(t, tok.ID)
	require.Len(t, events, 1)
	require.Equal(t, event.NotifyStatus("muted"), events[0].NotifyStatus)

	s.setEnabled(t, tok.ID, "enable")
	s.do(t, http.MethodGet, "/c/"+tok.ID, "", fromClient(intgClientIP))
	require.Eventually(t, func() bool {
		return len(s.telegram.alerts()) == 1
	}, intgWaitFor, intgTick, "a muted hit must not use up the dedup window")
}

type addressedConn struct{ net.Conn }

func (addressedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(intgClientIP), Port: 51000}
}

func readGreeting(t *testing.T, client net.Conn) {
	t.Helper()
	const packetHeaderLen = 4
	require.NoError(t, client.SetDeadline(time.Now().Add(intgWaitFor)))
	header := make([]byte, packetHeaderLen)
	_, err := io.ReadFull(client, header)
	require.NoError(t, err)
	_, err = io.CopyN(
		io.Discard, client, int64(header[0])|int64(header[1])<<8,
	)
	require.NoError(t, err)
}

func sendLogin(t *testing.T, client net.Conn, username string) string {
	t.Helper()
	const (
		loginHeaderLen = 32
		loginLen       = 64
	)
	login := make([]byte, loginLen)
	copy(login[loginHeaderLen:], username)
	_, err := client.Write(append([]byte{loginLen, 0, 0, 1}, login...))
	require.NoError(t, err)
	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	return string(reply)
}

func (s *intgStack) mysqlLogin(t *testing.T, username string) string {
	t.Helper()
	handler := mysql.NewHandler(
		s.tokenSvc,
		token.Recorder{Events: s.eventSvc},
	)
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.HandleConnection(context.Background(), addressedConn{server})
	}()
	readGreeting(t, client)
	reply := sendLogin(t, client, username)
	<-done
	return reply
}

func (s *intgStack) openAgain(t *testing.T) *event.Repository {
	t.Helper()
	conn, err := s.db.DB.Conn(context.Background())
	require.NoError(t, err)
	var connString string
	require.NoError(t, conn.Raw(func(driverConn any) error {
		pgConn, ok := driverConn.(*stdlib.Conn)
		require.True(t, ok)
		connString = pgConn.Conn().Config().ConnString()
		return nil
	}))
	require.NoError(t, conn.Close())
	db, err := sqlx.Open("pgx", connString)
	require.NoError(t, err)
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Logf("db close: %v", cErr)
		}
	})
	return event.NewRepository(db)
}

func TestIntegration_ShutdownStoresWhatIsStillHappening(t *testing.T) {
	const receiverDelay = 300 * time.Millisecond
	s := bootStack(t, func(c *config.Config) {
		c.MySQL.Enabled = true
		c.MySQL.Addr = "127.0.0.1:0"
	})
	s.telegram.delay = receiverDelay
	afterwards := s.openAgain(t)
	webbug := s.mint(t, "webbug")
	decoy := s.mint(t, "mysql")

	ctx, sigterm := context.WithCancel(context.Background())
	defer sigterm()
	var background sync.WaitGroup
	listener, err := listenForMySQL(ctx, s.cfg.MySQL)
	require.NoError(t, err)
	spawnMySQLDecoy(ctx, listener, &background, s.tokenSvc, s.eventSvc)
	intruder, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	readGreeting(t, intruder)
	s.do(t, http.MethodGet, "/c/"+webbug.ID, "", fromClient(intgClientIP))

	sigterm()
	closed := make(chan error, 1)
	go func() {
		closed <- drainAndClose(
			s.cfg, s.logger, &background, s.notifySvc, s.spool,
			nil, s.rdb, s.db,
		)
	}()
	time.Sleep(receiverDelay / 3)
	reply := sendLogin(t, intruder, "canary_"+decoy.ID)
	require.NoError(t, <-closed)

	require.Contains(t, reply, "Access denied")
	for _, tok := range []mintedToken{webbug, decoy} {
		list, err := afterwards.ListByToken(
			context.Background(), tok.ID, event.ListOptions{},
		)
		require.NoError(t, err)
		require.Len(t, list.Events, 1)
		require.Equal(t, event.NotifySent, list.Events[0].NotifyStatus)
	}
}

func (s *intgStack) lockTable(t *testing.T, name string) (unlock func()) {
	t.Helper()
	tx, err := s.db.DB.BeginTxx(context.Background(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`LOCK TABLE ` + name + ` IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)
	unlock = sync.OnceFunc(func() { require.NoError(t, tx.Rollback()) })
	t.Cleanup(unlock)
	return unlock
}

func TestIntegration_TheAPISaysThatPostgresDoesNotAnswer(t *testing.T) {
	const patience = 300 * time.Millisecond
	s := bootStack(t, func(c *config.Config) {
		c.Server.RequestTimeout = patience
	})
	tok := s.mint(t, "webbug")
	s.lockTable(t, "tokens")

	for _, request := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/m/" + tok.ManageID, ""},
		{http.MethodDelete, "/api/m/" + tok.ManageID, ""},
		{http.MethodPost, "/api/tokens", createBody("webbug")},
		{http.MethodGet, "/api/admin/stats", ""},
	} {
		t.Run(request.method+" "+request.path, func(t *testing.T) {
			status, body := s.do(
				t, request.method, request.path, request.body,
				map[string]string{
					"Authorization": "Bearer " + intgOperatorToken,
				},
			)

			require.Equal(t, http.StatusServiceUnavailable, status, body)
			require.Contains(t, body, "the database does not answer")
		})
	}
	require.Zero(t, s.db.DB.Stats().WaitCount,
		"a request that gives up must not keep its connection")
}

func TestIntegration_AHitDuringAnOutageIsStoredOnceItIsOver(t *testing.T) {
	const imageOfAWebBug = "image/jpeg"
	for table, tc := range map[string]struct {
		alertsMeanwhile int
		answer          string
	}{
		"tokens": {0, pixel.ContentType},
		"events": {1, imageOfAWebBug},
	} {
		t.Run(table, func(t *testing.T) {
			s := bootStack(t, nil)
			tok := s.mint(t, "webbug")
			unlock := s.lockTable(t, table)

			resp, err := http.Get(s.srv.URL + "/c/" + tok.ID)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, tc.answer, resp.Header.Get("Content-Type"))
			time.Sleep(intgSettle)
			require.Len(t, s.telegram.alerts(), tc.alertsMeanwhile)
			over := time.Now()
			unlock()

			require.Eventually(t, func() bool {
				events := s.events(t, tok.ID)
				return len(events) == 1 &&
					events[0].NotifyStatus == event.NotifySent
			}, intgWaitFor, intgTick)
			require.True(t, s.events(t, tok.ID)[0].TriggeredAt.Before(over))
			require.Len(t, s.telegram.alerts(), 1)
			counted, err := token.NewRepository(s.db.DB).GetByID(
				context.Background(), tok.ID,
			)
			require.NoError(t, err)
			require.Equal(t, int64(1), counted.TriggerCount)
		})
	}
}

func TestIntegration_DisabledMySQLTokenRecordsWithoutAlerting(t *testing.T) {
	s := bootStack(t, func(c *config.Config) { c.MySQL.Enabled = true })
	tok := s.mint(t, "mysql")
	s.setEnabled(t, tok.ID, "disable")

	reply := s.mysqlLogin(t, "canary_"+tok.ID)
	time.Sleep(intgSettle)

	require.Contains(t, reply, "Access denied")
	require.Empty(t, s.telegram.alerts())
	require.Len(t, s.events(t, tok.ID), 1)
}

func TestIntegration_MySQLTokenHasNoHTTPTriggerURL(t *testing.T) {
	s := bootStack(t, func(c *config.Config) { c.MySQL.Enabled = true })
	tok := s.mint(t, "mysql")
	require.Empty(t, tok.TriggerURL)

	_, body := s.do(t, http.MethodGet, "/api/m/"+tok.ManageID, "", nil)
	require.NotContains(t, body, "/c/"+tok.ID)
}
