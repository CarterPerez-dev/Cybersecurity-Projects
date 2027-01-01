/*
©AngelaMos | 2026
config_test.go

Tests for the settings that Load and LoadServer accept and refuse

Each test writes a small YAML file and sets only the variables it is about.

Tests:
  Every variable reaches its setting
  The backend does not start without the addresses of Postgres and Redis
  Not every origin can send cookies
  The private key is the only key file, and a path for a public one is ignored
  Both sources of outages can be off, whether there is a token or not
  A duration of 0 means no limit for connections, and is refused elsewhere
  The time limit of a request has to end before that of sending the answer
  A limit of requests that would let nobody in is refused
  The health check finds the server also without the file and the database URL
  The address of the collector can have a scheme, but it needs a port
  Tracing in production is encrypted, and the sample rate is a share of 1. In
    development an address is enough, and a tenth of the requests is traced

Connects to:
  config.go - the code under test
*/

package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

func settings(t *testing.T, yaml string) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	return path
}

func load(t *testing.T, yaml string) (*config.Config, error) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://localhost/monitor")
	t.Setenv("REDIS_URL", "redis://localhost")
	return config.Load(settings(t, yaml))
}

func TestLoad_NeedsNoFileForThePublicKey(t *testing.T) {
	for _, path := range []string{"", "keys/that-nobody-reads.pem"} {
		t.Setenv("JWT_PUBLIC_KEY_PATH", path)
		_, err := load(t, "")
		require.NoError(t, err)
	}

	t.Setenv("JWT_PRIVATE_KEY_PATH", "")
	_, err := load(t, "")
	require.ErrorContains(t, err, "JWT_PRIVATE_KEY_PATH")
}

func TestLoad_FollowsEveryVariable(t *testing.T) {
	for name, value := range map[string]string{
		"APP_ENVIRONMENT":             "production",
		"PUBLIC_URL":                  "https://monitor.example.com",
		"HOST":                        "192.0.2.1",
		"PORT":                        "9100",
		"TRUSTED_PROXY_HOPS":          "2",
		"WS_MAX_CONNS_PER_IP":         "3",
		"WS_MAX_SUBSCRIBERS":          "4",
		"JWT_PRIVATE_KEY_PATH":        "key.pem",
		"JWT_ACCESS_TOKEN_EXPIRE":     "5m",
		"JWT_REFRESH_TOKEN_EXPIRE":    "6h",
		"JWT_ISSUER":                  "monitor",
		"JWT_AUDIENCE":                "its API",
		"RATE_LIMIT_REQUESTS":         "7",
		"RATE_LIMIT_WINDOW":           "8s",
		"RATE_LIMIT_BURST":            "9",
		"LOG_LEVEL":                   "debug",
		"LOG_FORMAT":                  "text",
		"OTEL_ENABLED":                "true",
		"OTEL_EXPORTER_OTLP_ENDPOINT": "collector:4317",
		"OTEL_INSECURE":               "false",
		"OTEL_SAMPLE_RATE":            "0.5",
		"OTEL_SERVICE_NAME":           "monitor",
		"COINBASE_ENABLED":            "false",
		"NVD_API_KEY":                 "of NVD",
		"CF_RADAR_TOKEN":              "of Radar",
		"GREYNOISE_API_KEY":           "of GreyNoise",
		"ABUSEIPDB_API_KEY":           "of AbuseIPDB",
		"NOTIFICATION_ENCRYPTION_KEY": "of the channels",
	} {
		t.Setenv(name, value)
	}
	cfg, err := load(t, "")
	require.NoError(t, err)

	require.True(t, cfg.IsProduction())
	require.Equal(t, "https://monitor.example.com", cfg.App.PublicURL)
	require.Equal(t, "postgres://localhost/monitor", cfg.Database.URL)
	require.Equal(t, "redis://localhost", cfg.Redis.URL)
	require.Equal(t, "192.0.2.1:9100", cfg.Server.Address())
	require.Equal(t, 2, cfg.Server.TrustedProxyHops)
	require.Equal(t, 3, cfg.Server.WSMaxConnsPerIP)
	require.Equal(t, 4, cfg.Server.WSMaxSubscribers)
	require.Equal(t, config.JWTConfig{
		PrivateKeyPath: "key.pem", Issuer: "monitor", Audience: "its API",
		AccessTokenExpire: 5 * time.Minute, RefreshTokenExpire: 6 * time.Hour,
	}, cfg.JWT)
	require.Equal(t, config.RateLimitConfig{
		Requests: 7, Window: 8 * time.Second, Burst: 9,
	}, cfg.RateLimit)
	require.Equal(t, config.LogConfig{Level: "debug", Format: "text"}, cfg.Log)
	require.Equal(t, config.OtelConfig{
		Enabled: true, Endpoint: "collector:4317", ServiceName: "monitor",
		SampleRate: 0.5,
	}, cfg.Otel)
	require.False(t, cfg.Collectors.Coinbase.Enabled)
	require.Equal(t, "of NVD", cfg.Collectors.CVE.NVDAPIKey)
	require.Equal(t, "of Radar", cfg.Collectors.CFRadar.BearerToken)
	require.Equal(t, "of GreyNoise", cfg.Collectors.GreyNoise.APIKey)
	require.Equal(t, "of AbuseIPDB", cfg.Collectors.AbuseIPDB.APIKey)
	require.Equal(t, "of the channels", cfg.Notifications.EncryptionKey)
}

func TestLoad_NeedsTheAddressesOfBothDatabases(t *testing.T) {
	addresses := map[string]string{
		"DATABASE_URL": "postgres://localhost/monitor",
		"REDIS_URL":    "redis://localhost",
	}
	for missing := range addresses {
		t.Run(missing, func(t *testing.T) {
			for name, address := range addresses {
				t.Setenv(name, address)
			}
			t.Setenv(missing, "")
			_, err := config.Load(settings(t, ""))
			require.ErrorContains(t, err, missing)
		})
	}
}

func TestLoad_RefusesTheCookiesOfEveryOrigin(t *testing.T) {
	for cors, isRefused := range map[string]bool{
		`{allowed_origins: ["*"], allow_credentials: true}`:                 true,
		`{allowed_origins: ["*"], allow_credentials: false}`:                false,
		`{allowed_origins: ["https://a.example"], allow_credentials: true}`: false,
	} {
		_, err := load(t, "cors: "+cors)
		if isRefused {
			require.ErrorContains(t, err, "wildcard", cors)
		} else {
			require.NoError(t, err, cors)
		}
	}
}

func TestLoad_BothSourcesOfOutagesCanBeTurnedOff(t *testing.T) {
	for _, token := range []string{"", "of Radar"} {
		t.Setenv("CF_RADAR_TOKEN", token)
		cfg, err := load(t,
			"collectors: {cfradar: {enabled: false}, ioda: {enabled: false}}")
		require.NoError(t, err)
		require.False(t, cfg.Collectors.CFRadar.Enabled)
		require.False(t, cfg.Collectors.IODA.Enabled)
	}
}

func TestLoad_RefusesDurationsThatCannotWork(t *testing.T) {
	cfg, err := load(t,
		"database: {conn_max_lifetime: 0, conn_max_idle_time: 0}")
	require.NoError(t, err)
	require.Zero(t, cfg.Database.ConnMaxLifetime)

	for yaml, name := range map[string]string{
		"database: {conn_max_lifetime: -1h}":  "database.conn_max_lifetime",
		"database: {conn_max_idle_time: -1s}": "database.conn_max_idle_time",
		"jwt: {access_token_expire: 0}":       "JWT_ACCESS_TOKEN_EXPIRE",
		"jwt: {refresh_token_expire: -24h}":   "JWT_REFRESH_TOKEN_EXPIRE",
		"server: {read_timeout: 0}":           "server.read_timeout",
		"server: {write_timeout: -1s}":        "server.write_timeout",
		"server: {request_timeout: 0}":        "server.request_timeout",
		"server: {request_timeout: 30s}":      "server.request_timeout",
	} {
		_, err := load(t, yaml)
		require.ErrorContains(t, err, name)
	}
}

func TestLoad_RefusesALimitThatLetsNobodyIn(t *testing.T) {
	_, err := load(t, "rate_limit: {requests: 1, burst: 1}")
	require.NoError(t, err)

	for yaml, failure := range map[string]string{
		"rate_limit: {requests: 0}":  "RATE_LIMIT_REQUESTS is 0",
		"rate_limit: {requests: -1}": "RATE_LIMIT_REQUESTS is -1",
		"rate_limit: {burst: 0}":     "RATE_LIMIT_BURST is 0",
	} {
		_, err := load(t, yaml)
		require.ErrorContains(t, err, failure)
	}
}

func TestLoadServer_FindsTheAddressOfTheHealthCheck(t *testing.T) {
	for _, name := range []string{"HOST", "PORT"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	missing := filepath.Join(t.TempDir(), "config.yaml")
	for name, tc := range map[string]struct {
		file, port string
		address    string
	}{
		"nothing is set":       {missing, "", "127.0.0.1:8080"},
		"a variable":           {missing, "9100", "127.0.0.1:9100"},
		"a file":               {settings(t, "server: {port: 9000}"), "", "127.0.0.1:9000"},
		"a file and variables": {settings(t, "server: {port: 9000}"), "9100", "127.0.0.1:9100"},
		"all addresses of IPv6": {
			settings(t, `server: {host: "::"}`), "", "127.0.0.1:8080",
		},
		"one address": {
			settings(t, "server: {host: 192.0.2.1}"), "", "192.0.2.1:8080",
		},
		"one address of IPv6": {
			settings(t, `server: {host: "2001:db8::1"}`), "",
			"[2001:db8::1]:8080",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.port != "" {
				t.Setenv("PORT", tc.port)
			}
			server, err := config.LoadServer(tc.file)
			require.NoError(t, err)
			require.Equal(t, tc.address, server.LocalAddress())
		})
	}
	_, err := config.LoadServer(settings(t, "server: ["))
	require.Error(t, err)
}

func TestOtelConfig_TakesAnAddressWithAndWithoutAScheme(t *testing.T) {
	for endpoint, tc := range map[string]struct {
		isInsecure  bool
		address     string
		isEncrypted bool
	}{
		"localhost:4317":                      {true, "localhost:4317", false},
		"collector.example.com:4317":          {false, "collector.example.com:4317", true},
		"http://localhost:4317":               {false, "localhost:4317", false},
		"https://collector.example.com:4317/": {true, "collector.example.com:4317", true},
	} {
		address, isEncrypted, err := config.OtelConfig{
			Endpoint: endpoint, Insecure: tc.isInsecure,
		}.Target()
		require.NoError(t, err)
		require.Equal(t, tc.address, address)
		require.Equal(t, tc.isEncrypted, isEncrypted, endpoint)
	}
	for _, endpoint := range []string{
		"", "localhost", ":4317", "http://localhost", "localhost:http",
		"grpc://localhost:4317", "http://localhost:4317/v1/traces",
	} {
		_, _, err := config.OtelConfig{Endpoint: endpoint}.Target()
		require.ErrorContains(t, err, "OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
	}
}

func TestLoad_TracingNeedsOnlyAnAddressAtHome(t *testing.T) {
	t.Setenv("OTEL_ENABLED", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:4317")
	cfg, err := load(t, "")
	require.NoError(t, err)
	require.InDelta(t, 0.1, cfg.Otel.SampleRate, 0)
	_, isEncrypted, err := cfg.Otel.Target()
	require.NoError(t, err)
	require.False(t, isEncrypted)
}

func TestLoad_ChecksTheTracingOnlyIfItIsOn(t *testing.T) {
	const plain, encrypted = "http://collector:4317", "https://collector:4317"
	const inPublic, atHome = "production", "development"
	for name, tc := range map[string]struct {
		environment, enabled, endpoint, rate string
		reason                               string
	}{
		"off":             {inPublic, "false", "nonsense", "7", ""},
		"in development":  {atHome, "true", plain, "1", ""},
		"in production":   {inPublic, "true", encrypted, "0", ""},
		"plain in public": {inPublic, "true", plain, "1", "in production"},
		"no address":      {atHome, "true", "collector", "1", "expected a host"},
		"more than all":   {atHome, "true", plain, "1.1", "OTEL_SAMPLE_RATE"},
		"less than none":  {atHome, "true", plain, "-0.1", "OTEL_SAMPLE_RATE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("APP_ENVIRONMENT", tc.environment)
			t.Setenv("OTEL_ENABLED", tc.enabled)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint)
			t.Setenv("OTEL_SAMPLE_RATE", tc.rate)
			_, err := load(t, "")
			if tc.reason == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.reason)
		})
	}
}
