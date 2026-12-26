// ©AngelaMos | 2026
// main_test.go

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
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
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const offlineConfig = `
server:
  host: "127.0.0.1"
  port: %d
collectors:
  dshield: { enabled: false }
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
			"swpc":     time.Minute,
			"iss":      10 * time.Second,
			"coinbase": 30 * time.Second,
		},
		pollIntervals(config.CollectorsConfig{
			DShield: config.SourceConfig{Enabled: true, Interval: time.Hour},
			KEV:     config.SourceConfig{Enabled: false, Interval: time.Hour},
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

func startServer(t *testing.T, servers *errgroup.Group) (base string) {
	t.Helper()
	port := freePort(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(
		configPath, fmt.Appendf(nil, offlineConfig, port), 0o600))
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
	keys := t.TempDir()
	databaseURL := testdb.PostgresURL(t)
	t.Setenv("APP_ENVIRONMENT", "production")
	t.Setenv("DATABASE_URL", databaseURL)
	t.Setenv("REDIS_URL", testdb.RedisURL(t))
	t.Setenv("JWT_PRIVATE_KEY_PATH", filepath.Join(keys, "private.pem"))
	t.Setenv("JWT_PUBLIC_KEY_PATH", filepath.Join(keys, "public.pem"))

	var servers errgroup.Group
	base := startServer(t, &servers)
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
		startServer(t, &servers)
		require.Eventually(t, func() bool {
			var expired int
			err := db.Get(&expired, `
				SELECT count(*) FROM refresh_tokens WHERE expires_at < now()`)
			return err == nil && expired == 0
		}, 20*time.Second, 50*time.Millisecond)
	})
	t.Run("serves every documented route", func(t *testing.T) {
		// Anybody else gets a 401 or 403 before it turns out that an admin
		// route does not exist.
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
