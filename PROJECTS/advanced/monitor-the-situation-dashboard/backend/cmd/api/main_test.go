/*
©AngelaMos | 2026
main_test.go

Tests for the start of the server and for what main.go decides itself

TestRun_OnAFreshDatabase starts the real server without collectors, with a
Postgres and a Redis in containers. The routes that it asks for come from the
README and the learn folder, so one that only exists there is noticed. It asks
as an admin, because a missing admin route gives other users a 403 and no 404.

Tests:
  A new installation takes an account, a login, and its default alert rules
  Only admins get into the routes for admins, and the command line makes the first
  Each client behind the proxy has limits of its own, and WebSockets one for all
  The snapshot and a WebSocket have the last events
  While Postgres hangs, a request gets a 503 in time and a WebSocket stays open
  Every answer has the headers of all middleware and a line in the log
  The log, the traces, the key and the health check follow the configuration
  A port that is taken ends the process, and the health checks say when it stops
  pollIntervals lists the enabled collectors with the time between two polls
  AbuseIPDB and DShield fill in what is known about an address

Connects to:
  main.go, create_admin.go - the code under test
  feeds_test.go, stages_test.go - use setEnvironment() and startServer() as well
  testdb.go - starts Postgres and Redis
*/

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/heartbeat"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/isc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/server"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ws"
)

const (
	loopback = "127.0.0.1"

	manyRequests = `
rate_limit:
  requests: 100000
  burst: 100000
`
)

const noCollectors = `
collectors:
  dshield: { enabled: false }
  ioda: { enabled: false }
  cfradar: { enabled: false }
  cve: { enabled: false }
  kev: { enabled: false }
  ransomware: { enabled: false }
  coinbase: { enabled: false }
  usgs: { enabled: false }
  swpc: { enabled: false }
  wikipedia: { enabled: false }
  gdelt: { enabled: false }
  iss: { enabled: false }
`

const behindAProxy = `
server: { trusted_proxy_hops: 1, ws_max_conns_per_ip: 1 }
`

func listen(t *testing.T) (listener net.Listener, port string) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
	require.NoError(t, err)
	_, port, err = net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return listener, port
}

func freePort(t *testing.T) string {
	t.Helper()
	listener, port := listen(t)
	require.NoError(t, listener.Close())
	return port
}

func TestPollIntervals_ListTheEnabledCollectors(t *testing.T) {
	require.Equal(t,
		map[string]time.Duration{
			"dshield":   time.Hour,
			"ioda":      10 * time.Minute,
			"swpc":      time.Minute,
			"iss":       10 * time.Second,
			"iss_orbit": 24 * time.Hour,
			"coinbase":  30 * time.Second,
		},
		pollIntervals(config.CollectorsConfig{
			DShield: config.SourceConfig{Enabled: true, Interval: time.Hour},
			IODA: config.SourceConfig{
				Enabled: true, Interval: 10 * time.Minute,
			},
			KEV: config.SourceConfig{Enabled: false, Interval: time.Hour},
			SWPC: config.SWPCConfig{
				Enabled:      true,
				FastInterval: time.Minute,
				SlowInterval: 3 * time.Hour,
			},
			ISS: config.ISSConfig{
				Enabled:          true,
				PositionInterval: 10 * time.Second,
				TLEInterval:      24 * time.Hour,
			},
			Coinbase: config.CoinbaseConfig{Enabled: true},
		}))
}

func answering(t *testing.T, status int, answer string) (baseURL string) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
		}),
	)
	t.Cleanup(srv.Close)
	return srv.URL
}

func withoutRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{})
	require.NoError(t, rdb.Close())
	return rdb
}

func watchHeartbeats(t *testing.T, base string) (requireNext func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	t.Cleanup(cancel)
	const path = "/v1/ws?topics=heartbeat"
	//nolint:bodyclose // the answer to an upgrade has no body
	conn, _, err := websocket.Dial(ctx, base+path, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return func() {
		_, message, err := conn.Read(ctx)
		require.NoError(t, err)
		require.Contains(t, string(message), `"ch":"heartbeat"`)
	}
}

func TestUseMiddleware_LetsAWebSocketThrough(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	hub := ws.NewHub(ws.HubConfig{})
	srv := server.New(server.Config{Logger: logger})
	useMiddleware(srv.Router(), &config.Config{
		RateLimit: config.RateLimitConfig{
			Requests: 100, Burst: 100, Window: time.Minute,
		},
	}, &core.Redis{Client: withoutRedis(t)}, logger)
	srv.Router().Get("/v1/ws", ws.NewHandlerWithConfig(
		ws.HandlerConfig{Hub: hub}).ServeHTTP)
	web := httptest.NewServer(srv.Router())
	defer web.Close()

	beating, stop := context.WithCancel(t.Context())
	defer stop()
	eventBus := bus.New(bus.Config{
		Broadcaster: ws.HubBroadcaster{Hub: hub}, Logger: logger,
	})
	go func() { _ = eventBus.Run(beating) }()
	go func() {
		_ = heartbeat.New(heartbeat.Config{
			Interval: 10 * time.Millisecond, Emitter: eventBus,
		}).Run(beating)
	}()
	watchHeartbeats(t, web.URL)()
}

func TestUseMiddleware_LimitsEachClientBehindTheProxyByItself(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	srv := server.New(server.Config{Logger: logger})
	useMiddleware(srv.Router(), &config.Config{
		Server: config.ServerConfig{TrustedProxyHops: 1},
		RateLimit: config.RateLimitConfig{
			Requests: 1, Burst: 1, Window: time.Hour,
		},
	}, &core.Redis{Client: withoutRedis(t)}, logger)
	srv.Router().Get("/", func(http.ResponseWriter, *http.Request) {})

	for _, tc := range []struct {
		client string
		status int
	}{
		{"203.0.113.1", http.StatusOK},
		{"203.0.113.1", http.StatusTooManyRequests},
		{"203.0.113.2", http.StatusOK},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Forwarded-For", tc.client)
		w := httptest.NewRecorder()
		srv.Router().ServeHTTP(w, r)
		require.Equal(t, tc.status, w.Code, tc.client)
	}
}

func TestUseMiddleware_HasItsPartInEveryAnswer(t *testing.T) {
	const page = "https://monitor.example.com"
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, nil))
	srv := server.New(server.Config{Logger: logger})
	useMiddleware(srv.Router(), &config.Config{
		App:  config.AppConfig{Environment: "production"},
		CORS: config.CORSConfig{AllowedOrigins: []string{page}},
		RateLimit: config.RateLimitConfig{
			Requests: 100, Burst: 100, Window: time.Minute,
		},
	}, &core.Redis{Client: withoutRedis(t)}, logger)
	srv.Router().Get("/", func(http.ResponseWriter, *http.Request) {})

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Origin", page)
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)
	for name, value := range map[string]string{
		"X-RateLimit-Limit":           "100",
		"Strict-Transport-Security":   "max-age=31536000",
		"Access-Control-Allow-Origin": page,
	} {
		require.Equal(t, value, w.Header().Get(name), name)
	}
	id := w.Header().Get("X-Request-ID")
	require.NotEmpty(t, id)
	require.Contains(t, logged.String(), "request_id="+id)
}

func TestEnsureJWTKey_WritesOnePrivateKeyAndKeepsIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	path := filepath.Join(dir, "private.pem")
	var written []byte
	for range 2 {
		require.NoError(t,
			ensureJWTKey(path, slog.New(slog.DiscardHandler)))
		key, err := os.ReadFile(path)
		require.NoError(t, err)
		if written != nil {
			require.Equal(t, written, key)
		}
		written = key
	}
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	info, err := files[0].Info()
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	_, err = auth.NewJWTManager(config.JWTConfig{PrivateKeyPath: path})
	require.NoError(t, err)
}

func TestAbuseIPDBEnricher_AnUnknownAddressIsAnAnswer(t *testing.T) {
	lookup := func(status int, answer string) (cfradar.Enrichment, error) {
		return abuseipdbEnricher{abuse: abuseipdb.NewCached(
			abuseipdb.NewClient(abuseipdb.ClientConfig{
				BaseURL: answering(t, status, answer),
			}), withoutRedis(t),
		)}.Lookup(t.Context(), "192.0.2.1")
	}

	known, err := lookup(http.StatusOK, `{"data":{"ipAddress":"192.0.2.1",
		"countryCode":"RU","isp":"ExampleNet","abuseConfidenceScore":95}}`)
	require.NoError(t, err)
	require.Equal(t, cfradar.Enrichment{
		Country: "RU", ISP: "ExampleNet", AbuseConfidence: 95,
	}, known)

	unknown, err := lookup(http.StatusUnprocessableEntity, "")
	require.NoError(t, err)
	require.Empty(t, unknown)

	_, err = lookup(http.StatusUnauthorized, "")
	require.Error(t, err)
}

func portOf(t *testing.T, baseURL string) string {
	t.Helper()
	address, err := url.Parse(baseURL)
	require.NoError(t, err)
	return address.Port()
}

func TestCheckHealth_AsksTheServerAtItsConfiguredPort(t *testing.T) {
	healthy := answering(t, http.StatusOK, "")
	stopping := answering(t, http.StatusServiceUnavailable, "")
	configured := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configured, []byte(
		"server:\n  host: 0.0.0.0\n  port: "+portOf(t, healthy)), 0o600))
	require.NoError(t, checkHealth(configured))

	withoutAFile := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PORT", portOf(t, healthy))
	require.NoError(t, checkHealth(withoutAFile))
	t.Setenv("PORT", portOf(t, stopping))
	require.EqualError(t, checkHealth(withoutAFile), "health check: status 503")
	require.EqualError(t, checkHealth(configured), "health check: status 503")
}

func TestCheckHealth_TellsDockerByTheExitCode(t *testing.T) {
	const isChild = "TEST_CHECKS_THE_HEALTH"
	if os.Getenv(isChild) != "" {
		os.Args = []string{"/app", "-config", "/config.yaml", "-healthcheck"}
		main()
		return
	}

	for status, code := range map[int]int{
		http.StatusOK: 0, http.StatusServiceUnavailable: 1,
	} {
		//nolint:gosec // the test starts itself
		child := exec.CommandContext(t.Context(), os.Args[0],
			"-test.run=^"+t.Name()+"$")
		child.Env = append(os.Environ(), isChild+"=1",
			"PORT="+portOf(t, answering(t, status, "")))
		_ = child.Run()
		require.Equal(t, code, child.ProcessState.ExitCode())
	}
}

var allocatedByImports = func() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}()

func TestCheckHealth_CostsLittleMemory(t *testing.T) {
	const aPasswordHash = 64 << 20
	require.Less(t, allocatedByImports, uint64(aPasswordHash))
}

func TestScanSourceEnricher_FindsACountryWithoutAnyKey(t *testing.T) {
	const (
		registeredInHongKong = `{"ip":{"as":57523,"ascountry":"HK"}}`
		notRouted            = `{"ip":{"as":0,"ascountry":"XX"}}`
		hostedInMoscow       = `{"data":{"ipAddress":"192.0.2.1",
			"countryCode":"RU"}}`
	)
	rdb := testdb.Redis(t)
	dshield := func(status int, answer string) *isc.Cached {
		return isc.NewCached(isc.NewClient(
			isc.ClientConfig{BaseURL: answering(t, status, answer)}), rdb)
	}
	abuse := func(status int, answer string) *abuseipdb.Cached {
		return abuseipdb.NewCached(abuseipdb.NewClient(
			abuseipdb.ClientConfig{BaseURL: answering(t, status, answer)}), rdb)
	}
	for name, tc := range map[string]struct {
		enricher scanSourceEnricher
		country  string
		failure  string
	}{
		"no key": {
			enricher: scanSourceEnricher{
				isc: dshield(http.StatusOK, registeredInHongKong),
			},
			country: "HK",
		},
		"AbuseIPDB knows better": {
			enricher: scanSourceEnricher{
				isc:   dshield(http.StatusForbidden, ""),
				abuse: abuse(http.StatusOK, hostedInMoscow),
			},
			country: "RU",
		},
		"AbuseIPDB refuses": {
			enricher: scanSourceEnricher{
				isc:   dshield(http.StatusOK, registeredInHongKong),
				abuse: abuse(http.StatusForbidden, ""),
			},
			country: "HK",
		},
		"address of nobody": {
			enricher: scanSourceEnricher{
				isc: dshield(http.StatusOK, notRouted),
			},
		},
		"no answer": {
			enricher: scanSourceEnricher{
				isc: dshield(http.StatusForbidden, ""),
			},
			failure: "client error 403",
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, rdb.FlushAll(t.Context()).Err())
			info, err := tc.enricher.Lookup(t.Context(), "192.0.2.1")
			require.Equal(t, tc.country, info.Country)
			if tc.failure == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.failure)
			}
		})
	}
}

func documentedRoutes(t *testing.T) []string {
	t.Helper()
	const project = "../../.."
	docs, err := filepath.Glob(filepath.Join(project, "learn", "*.md"))
	require.NoError(t, err)
	pattern := regexp.MustCompile(
		"[\\s`(](/v1/[\\w/{}:-]+|/\\.well-known/[\\w.]+)(\\*?)")
	routes, groups := map[string]bool{}, []string{}
	for _, doc := range append(docs, filepath.Join(project, "README.md")) {
		text, err := os.ReadFile(doc)
		require.NoError(t, err)
		for _, match := range pattern.FindAllStringSubmatch(string(text), -1) {
			if match[2] == "*" {
				groups = append(groups, match[1])
			} else {
				routes[match[1]] = true
			}
		}
	}
	names := slices.Sorted(maps.Keys(routes))
	for _, group := range groups {
		assert.True(t, slices.ContainsFunc(names, func(name string) bool {
			return strings.HasPrefix(name, group)
		}), "%s*", group)
	}
	return names
}

func setEnvironment(t *testing.T) (databaseURL string) {
	t.Helper()
	keys := t.TempDir()
	databaseURL = testdb.PostgresURL(t)
	t.Setenv("APP_ENVIRONMENT", "production")
	t.Setenv("DATABASE_URL", databaseURL)
	t.Setenv("REDIS_URL", testdb.RedisURL(t))
	t.Setenv("JWT_PRIVATE_KEY_PATH", filepath.Join(keys, "private.pem"))
	return databaseURL
}

func configure(t *testing.T, port, settings string) (configPath string) {
	t.Helper()
	t.Setenv("HOST", loopback)
	t.Setenv("PORT", port)
	configPath = filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(
		configPath, []byte(manyRequests+settings), 0o600))
	return configPath
}

func startServer(
	t *testing.T,
	servers *errgroup.Group,
	settings string,
) (base string) {
	t.Helper()
	port := freePort(t)
	configPath := configure(t, port, settings)
	servers.Go(func() error { return run(configPath) })

	base = "http://" + net.JoinHostPort(loopback, port)
	require.Eventually(t, func() bool {
		resp, err := http.Get(base + "/healthz")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 20*time.Second, 50*time.Millisecond)
	return base
}

func post[T any](
	t *testing.T,
	address, accessToken, body string,
) (data T, cookies []*http.Cookie) {
	t.Helper()
	req, err := http.NewRequest(
		http.MethodPost, address, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var answer struct {
		Data  T   `json:"data"`
		Error any `json:"error"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&answer))
	require.Less(t,
		resp.StatusCode, http.StatusMultipleChoices, answer.Error)
	return answer.Data, resp.Cookies()
}

func visit(
	t *testing.T,
	address, accessToken string,
) (status int, answer string) {
	t.Helper()
	return ask(t, http.MethodGet, address, accessToken, "")
}

func ask(
	t *testing.T,
	method, address, accessToken, body string,
) (status int, answer string) {
	t.Helper()
	req, err := http.NewRequest(method, address, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}

type rule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func rulesOf(t *testing.T, base, accessToken string) []rule {
	t.Helper()
	status, answer := visit(t, base+"/v1/me/alerts", accessToken)
	require.Equal(t, http.StatusOK, status, answer)
	var listed struct {
		Data []rule `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(answer), &listed))
	return listed.Data
}

func openWebSocket(t *testing.T, base, client string) (status int) {
	t.Helper()
	//nolint:bodyclose // the answer to an upgrade has no body
	conn, resp, err := websocket.Dial(t.Context(), base+"/v1/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{
			"X-Forwarded-For": {client},
		}})
	require.NotNil(t, resp, err)
	if err == nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	return resp.StatusCode
}

func whatIsPrinted(t *testing.T, command func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	terminal := os.Stdout
	defer func() { os.Stdout = terminal }()
	os.Stdout = writer
	command()
	require.NoError(t, writer.Close())
	printed, err := io.ReadAll(reader)
	require.NoError(t, err)
	return string(printed)
}

func TestSetupLogger_FollowsTheConfiguration(t *testing.T) {
	for first, cfg := range map[string]config.LogConfig{
		`"level":"DEBUG"`: {Level: "debug", Format: "json"},
		`"level":"INFO"`:  {Format: "json"},
		`"level":"WARN"`:  {Level: "warn", Format: "json"},
		`level=ERROR`:     {Level: "error", Format: "text"},
	} {
		printed := whatIsPrinted(t, func() {
			logger := setupLogger(cfg)
			for _, level := range []slog.Level{
				slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError,
			} {
				logger.Log(t.Context(), level, "")
			}
		})
		line, _, _ := strings.Cut(printed, "\n")
		require.Contains(t, line, first)
	}
}

func TestRun_EndsWithAnErrorIfItsPortIsTaken(t *testing.T) {
	setEnvironment(t)
	listener, port := listen(t)
	defer listener.Close()
	require.ErrorIs(t,
		run(configure(t, port, noCollectors)), syscall.EADDRINUSE)
}

func expectTraces(t *testing.T) (requireThem func(*testing.T)) {
	t.Helper()
	collector, _ := listen(t)
	t.Setenv("OTEL_ENABLED", "true")
	t.Setenv("OTEL_SAMPLE_RATE", "1")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT",
		"https://"+collector.Addr().String())
	return func(t *testing.T) {
		patience := time.AfterFunc(20*time.Second,
			func() { _ = collector.Close() })
		defer patience.Stop()
		conn, err := collector.Accept()
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		require.NoError(t, collector.Close())
	}
}

func requireHealthChecksBehindMiddleware(t *testing.T, base string) {
	t.Helper()
	for _, path := range []string{
		"/healthz", "/livez", "/readyz", "/v1/healthz", "/v1/readyz",
	} {
		resp, err := http.Get(base + path)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
		for _, header := range []string{
			"X-Request-ID", "X-RateLimit-Limit", "X-Frame-Options",
		} {
			require.NotEmpty(t, resp.Header.Get(header), header)
		}
	}
}

func TestRun_OnAFreshDatabase(t *testing.T) {
	const account = `{"email":"first@example.com","name":"First",
		"password":"correct horse"}`
	databaseURL := setEnvironment(t)
	requireTraces := expectTraces(t)
	var servers errgroup.Group
	base := startServer(t, &servers, noCollectors+behindAProxy)
	db := testdb.Connect(t, databaseURL)

	var login auth.AuthResponse
	t.Run("accepts a registration, and then a login", func(t *testing.T) {
		_, cookies := post[any](t, base+"/v1/auth/register", "", account)
		require.Empty(t, cookies)
		login, cookies = post[auth.AuthResponse](
			t, base+"/v1/auth/login", "", account)
		require.Len(t, cookies, 1)
		require.True(t, cookies[0].Secure)
	})
	t.Run("gives a new account the default rules", func(t *testing.T) {
		names := map[string]bool{}
		for _, r := range rulesOf(t, base, login.Tokens.AccessToken) {
			names[r.Name] = true
		}
		for _, def := range alerts.Defaults() {
			require.Contains(t, names, def.Name)
		}
	})
	t.Run("does not bring back a default rule at a login", func(t *testing.T) {
		removed := rulesOf(t, base, login.Tokens.AccessToken)[0]
		status, _ := ask(t, http.MethodDelete,
			base+"/v1/me/alerts/"+removed.ID, login.Tokens.AccessToken, "")
		require.Equal(t, http.StatusNoContent, status)

		login, _ = post[auth.AuthResponse](
			t, base+"/v1/auth/login", "", account)
		left := rulesOf(t, base, login.Tokens.AccessToken)
		require.Len(t, left, len(alerts.Defaults())-1)
		for _, r := range left {
			require.NotEqual(t, removed.Name, r.Name)
		}
	})
	t.Run("lets only admins use the routes for admins", func(t *testing.T) {
		ownAccount := "/v1/admin/users/" + login.User.ID
		status, _ := ask(t, http.MethodPut, base+ownAccount,
			login.Tokens.AccessToken, `{"role":"admin"}`)
		require.Equal(t, http.StatusForbidden, status)
		for _, route := range []string{
			"/v1/admin/users", ownAccount, "/v1/admin/stats",
			"/v1/admin/stats/db",
		} {
			status, _ = visit(t, base+route, login.Tokens.AccessToken)
			require.Equal(t, http.StatusForbidden, status, route)
		}
	})
	t.Run("tells the clients behind its proxy apart", func(t *testing.T) {
		const laptop, phone = "203.0.113.1", "203.0.113.2"
		require.Equal(t,
			http.StatusSwitchingProtocols, openWebSocket(t, base, laptop))
		require.Equal(t,
			http.StatusTooManyRequests, openWebSocket(t, base, laptop))
		require.Equal(t,
			http.StatusSwitchingProtocols, openWebSocket(t, base, phone))

		req, err := http.NewRequest(http.MethodPost,
			base+"/v1/auth/login", strings.NewReader(account))
		require.NoError(t, err)
		req.Header.Set("X-Forwarded-For", phone)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		_, sessions := visit(
			t, base+"/v1/auth/sessions", login.Tokens.AccessToken)
		require.Contains(t, sessions, `"ip_address":"`+phone+`"`)
	})
	t.Run("keeps the last events for new browsers", func(t *testing.T) {
		require.Eventually(t, func() bool {
			resp, err := http.Get(base + "/v1/snapshot")
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			var snapshot struct {
				Data map[events.Topic]json.RawMessage `json:"data"`
			}
			return json.NewDecoder(resp.Body).Decode(&snapshot) == nil &&
				snapshot.Data[events.TopicHeartbeat] != nil
		}, 20*time.Second, 500*time.Millisecond)
	})
	t.Run("answers health checks behind its middleware", func(t *testing.T) {
		requireHealthChecksBehindMiddleware(t, base)
	})
	t.Run("sends traces if they are on", requireTraces)
	t.Run("opens a WebSocket for the events", func(t *testing.T) {
		watchHeartbeats(t, base)()
	})
	t.Run("takes a rule without a key for alerts", func(t *testing.T) {
		post[any](t, base+"/v1/me/alerts", login.Tokens.AccessToken,
			`{"name":"every heartbeat","topic":"heartbeat","enabled":true}`)
	})
	t.Run("has only as many WebSockets as configured", func(t *testing.T) {
		small := startServer(t, &servers,
			noCollectors+"\nserver: { ws_max_subscribers: 1 }\n")
		watchHeartbeats(t, small)()
		//nolint:bodyclose // the answer to an upgrade has no body
		conn, _, err := websocket.Dial(t.Context(), small+"/v1/ws", nil)
		require.NoError(t, err)
		_, _, err = conn.Read(t.Context())
		require.Equal(t,
			websocket.StatusTryAgainLater, websocket.CloseStatus(err), err)
	})
	t.Run("deletes expired sessions when it starts", func(t *testing.T) {
		_, err := db.Exec(`
			INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
			SELECT id, 'expired', gen_random_uuid(), now() - interval '2 days'
			  FROM users`)
		require.NoError(t, err)
		startServer(t, &servers, noCollectors)
		require.Eventually(t, func() bool {
			var expired int
			err := db.Get(&expired, `
				SELECT count(*) FROM refresh_tokens WHERE expires_at < now()`)
			return err == nil && expired == 0
		}, 20*time.Second, 50*time.Millisecond)
	})
	t.Run("serves every documented route", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET role = $1`, user.RoleAdmin)
		require.NoError(t, err)
		routes := documentedRoutes(t)
		require.Greater(t, len(routes), 10)
		placeholder := regexp.MustCompile(`{\w+}`)
		for _, route := range routes {
			status, _ := visit(t,
				base+placeholder.ReplaceAllString(route, login.User.ID),
				login.Tokens.AccessToken)
			assert.NotEqual(t, http.StatusNotFound, status, route)
		}
	})
	t.Run("answers in time while Postgres hangs", func(t *testing.T) {
		hasty := startServer(t, &servers,
			noCollectors+"\nserver: { request_timeout: 1s }\n")
		requireNextHeartbeat := watchHeartbeats(t, hasty)
		lock, err := db.Beginx()
		require.NoError(t, err)
		defer func() { _ = lock.Rollback() }()
		_, err = lock.Exec(`LOCK TABLE users, kev_entries, collector_state`)
		require.NoError(t, err)

		var visitors sync.WaitGroup
		for _, route := range []string{
			"/v1/intel/kev", "/v1/collectors", "/v1/auth/me", "/v1/users/me",
			"/v1/admin/users", "/v1/admin/stats",
			"/v1/notifications/channels", "/v1/me/alerts",
		} {
			visitors.Go(func() {
				status, answer := visit(
					t, hasty+route, login.Tokens.AccessToken)
				assert.Equal(t, http.StatusServiceUnavailable, status, route)
				assert.Contains(t, answer, `"code":"TIMEOUT"`, route)
			})
		}
		visitors.Wait()
		require.Eventually(t, func() bool {
			var waiting int
			err := db.Get(&waiting, `
				SELECT count(*) FROM pg_stat_activity
				 WHERE datname = current_database()
				   AND wait_event_type = 'Lock'`)
			return err == nil && waiting == 0
		}, 20*time.Second, 50*time.Millisecond,
			"Postgres still has a query of a request that was answered")

		require.NoError(t, lock.Rollback())
		require.Eventually(t, func() bool {
			status, _ := visit(t, hasty+"/v1/intel/kev", "")
			return status == http.StatusOK
		}, 20*time.Second, 50*time.Millisecond)
		requireNextHeartbeat()
		requireNextHeartbeat()
	})
	t.Run("makes an admin on the command line", func(t *testing.T) {
		const configPath, address = "../../config.yaml", "boss@example.com"
		require.ErrorContains(t,
			createAdmin(configPath, "boss"), "not an email address")
		_, password, _ := strings.Cut(whatIsPrinted(t, func() {
			require.NoError(t, createAdmin(configPath, address))
		}), "password: ")
		admin, _ := post[auth.AuthResponse](t, base+"/v1/auth/login", "",
			fmt.Sprintf(`{"email":%q,"password":%q}`,
				address, strings.TrimSpace(password)))
		status, stats := visit(
			t, base+"/v1/admin/stats", admin.Tokens.AccessToken)
		require.Equal(t, http.StatusOK, status)
		for _, name := range []string{"database", "redis"} {
			require.Contains(t, stats, `"`+name+`":{"healthy":true,"stats":{`)
		}
	})

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.Eventually(t, func() bool {
		status, _ := visit(t, base+"/healthz", "")
		return status == http.StatusServiceUnavailable
	}, drainDelay, 10*time.Millisecond,
		"a load balancer has to hear of the end before it comes")
	require.NoError(t, servers.Wait())
}
