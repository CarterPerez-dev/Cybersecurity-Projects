/*
©AngelaMos | 2026
main_test.go

Tests for the start of the server and for what main.go decides itself

TestRun_OnAFreshDatabase starts the real server without collectors, with a
Postgres and a Redis in containers. The routes that it asks for come from the
README and the learn folder, so one that only exists there is noticed. It asks
as an admin, because a missing admin route gives other users a 403 and no 404.

Tests:
  A new installation accepts a registration, with a cookie for HTTPS only
  The snapshot has the last events, and a start deletes expired sessions
  Every route in the documents exists
  pollIntervals lists the enabled collectors with the time between two polls
  A scan source gets its country from AbuseIPDB, or else from DShield

Connects to:
  main.go - the code under test
  feeds_test.go - uses setEnvironment() and startServer() as well
  testdb.go - starts Postgres and Redis
*/

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/abuseipdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich/isc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const serverConfig = `
server:
  host: "127.0.0.1"
  port: %d
rate_limit:
  requests: 100000
  burst: 100000
`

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

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	addr, ok := l.Addr().(*net.TCPAddr)
	require.True(t, ok)
	return addr.Port
}

func TestPollIntervals_ListTheEnabledCollectors(t *testing.T) {
	require.Equal(t,
		map[string]time.Duration{
			"dshield":  time.Hour,
			"ioda":     10 * time.Minute,
			"swpc":     time.Minute,
			"iss":      10 * time.Second,
			"coinbase": 30 * time.Second,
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
				Enabled: true, PositionInterval: 10 * time.Second,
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
	t.Setenv("JWT_PUBLIC_KEY_PATH", filepath.Join(keys, "public.pem"))
	return databaseURL
}

func startServer(
	t *testing.T,
	servers *errgroup.Group,
	collectors string,
) (base string) {
	t.Helper()
	port := freePort(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(
		configPath, fmt.Appendf(nil, serverConfig+collectors, port), 0o600))
	servers.Go(func() error { return run(configPath) })

	base = fmt.Sprintf("http://127.0.0.1:%d", port)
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

func TestRun_OnAFreshDatabase(t *testing.T) {
	databaseURL := setEnvironment(t)
	var servers errgroup.Group
	base := startServer(t, &servers, noCollectors)
	db := testdb.Connect(t, databaseURL)

	var registered struct {
		Data auth.AuthResponse `json:"data"`
	}
	t.Run("accepts a registration", func(t *testing.T) {
		resp, err := http.Post(
			base+"/v1/auth/register",
			"application/json",
			strings.NewReader(
				`{"email":"first@example.com","password":"correct horse","name":"First"}`,
			),
		)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))
		require.Len(t, resp.Cookies(), 1)
		require.True(t, resp.Cookies()[0].Secure)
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
		for _, route := range routes {
			req, err := http.NewRequest(http.MethodGet, base+route, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization",
				"Bearer "+registered.Data.Tokens.AccessToken)
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.NotEqual(t, http.StatusNotFound, resp.StatusCode, route)
		}
	})

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	require.NoError(t, servers.Wait())
}
