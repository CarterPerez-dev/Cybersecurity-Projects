/*
©AngelaMos | 2026
config_test.go

Tests for the defaults, the file, the checks and the environment variables

load calls Load with exactly the variables that a test names. All others that
the backend knows are blank, whatever the machine has set.

Tests:
  A value that cannot work is refused, the error names it, and asking again
    gives the same answer
  Values at the edge of what works are taken, and capital letters as well
  Everything that is wrong is named at once
  Production can send traces, but not without TLS
  The environment wins over the file, and the file over the defaults
  A setting in the file that does not exist is refused, the shipped file is not
  Links to the manage page use the base URL unless they have their own
  The server can listen on an IPv6 address, or on all if the file has no host
  A blank variable keeps the default, and an unknown one is ignored
  Aliases lead to the same setting, and TRUSTED_PROXY_CIDRS becomes a list

Connects to:
  config.go - the code under test
  deployment_test.go - uses load() as well
*/

package config

import (
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	noFile      = ""
	shippedFile = "../../config.yaml"
)

func load(
	t *testing.T,
	configPath string,
	environment map[string]string,
) (*Config, error) {
	t.Helper()
	settings := map[string]string{
		"DATABASE_URL": "postgres://canary@postgres/canary",
		"REDIS_URL":    "redis://redis:6379/0",
	}
	maps.Copy(settings, environment)
	for name := range envKeyMap {
		t.Setenv(name, settings[name])
	}
	return Load(configPath)
}

func mustLoad(
	t *testing.T,
	configPath string,
	environment map[string]string,
) *Config {
	t.Helper()
	c, err := load(t, configPath, environment)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func configFile(t *testing.T, content string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestLoad_RefusesWhatCannotWork(t *testing.T) {
	for _, tc := range []struct{ name, value, named string }{
		{"DATABASE_URL", "", "DATABASE_URL"},
		{"DATABASE_URL", "postgres://canary:pa/ss@db/canary", "DATABASE_URL"},
		{"DATABASE_URL", "host=db default_query_exec_mode=x", "DATABASE_URL"},
		{"DATABASE_URL", "host=db sslmode=require sslrootcert=/x", "a file"},
		{"REDIS_URL", "", "REDIS_URL"},
		{"REDIS_URL", "localhost:6379", "REDIS_URL"},
		{"APP_ENVIRONMENT", "prod", "APP_ENVIRONMENT"},
		{"HOST", "0.0.0.0:8080", "HOST"},
		{"PORT", "0", "PORT"},
		{"PORT", "65536", "PORT"},
		{"PORT", "http", "server.port"},
		{"TRUSTED_PROXY_CIDRS", "10.0.0.0/8, 172.20.0.5", "TRUSTED_PROXY_CIDRS"},
		{"LOG_LEVEL", "warning", "log.level"},
		{"LOG_FORMAT", "logfmt", "LOG_FORMAT"},
		{"RATE_LIMIT_REQUESTS", "0", "RATE_LIMIT_"},
		{"RATE_LIMIT_WINDOW", "0", "RATE_LIMIT_WINDOW"},
		{"RATE_LIMIT_BURST", "0", "RATE_LIMIT_"},
		{"RATE_LIMIT_CREATE_MIN_RATE", "0", "RATE_LIMIT_"},
		{"RATE_LIMIT_CREATE_MIN_BURST", "0", "RATE_LIMIT_"},
		{"RATE_LIMIT_CREATE_HOUR_RATE", "0", "RATE_LIMIT_"},
		{"RATE_LIMIT_CREATE_HOUR_BURST", "0", "RATE_LIMIT_"},
		{"OTEL_SAMPLE_RATE", "5", "OTEL_SAMPLE_RATE"},
		{"OTEL_SAMPLE_RATE", "-0.1", "OTEL_SAMPLE_RATE"},
		{"OTEL_SAMPLE_RATE", "NaN", "OTEL_SAMPLE_RATE"},
		{"OTEL_ENABLED", "true", "OTEL_EXPORTER_OTLP_ENDPOINT"},
		{"PUBLIC_BASE_URL", "canary.example.com", "PUBLIC_BASE_URL"},
		{"PUBLIC_BASE_URL", "ftp://canary.example.com", "PUBLIC_BASE_URL"},
		{"PUBLIC_BASE_URL", "https://", "PUBLIC_BASE_URL"},
		{"PUBLIC_BASE_URL", "https://example.com/?a=b", "PUBLIC_BASE_URL"},
		{"CANARY_MANAGE_URL", "canary.example.com", "CANARY_MANAGE_URL"},
		{"NOTIFY_TELEGRAM_API_BASE", "x", "NOTIFY_TELEGRAM_API_BASE"},
		{"MYSQL_FAKE_ENABLED", "yes", "mysql.enabled"},
		{"MYSQL_FAKE_ADDR", "0.0.0.0", "MYSQL_FAKE_ADDR"},
		{"MYSQL_FAKE_ADDR", "0.0.0.0:0", "MYSQL_FAKE_ADDR"},
		{"MYSQL_FAKE_ADDR", "0.0.0.0:70000", "MYSQL_FAKE_ADDR"},
		{"MYSQL_PUBLIC_HOST", "db.example.com:3306", "MYSQL_PUBLIC_HOST"},
		{"MYSQL_PUBLIC_HOST", "https://db.example.com", "MYSQL_PUBLIC_HOST"},
		{"MYSQL_PUBLIC_PORT", "0", "MYSQL_PUBLIC_PORT"},
		{"MYSQL_PUBLIC_PORT", "70000", "MYSQL_PUBLIC_PORT"},
		{"NOTIFY_DEDUP_TTL", "0", "NOTIFY_DEDUP_TTL"},
		{"NOTIFY_DEDUP_TTL", "-5m", "NOTIFY_DEDUP_TTL"},
		{"NOTIFY_DEDUP_TTL", "999us", "NOTIFY_DEDUP_TTL"},
		{"NOTIFY_SEND_TIMEOUT", "0", "NOTIFY_SEND_TIMEOUT"},
		{"NOTIFY_SEND_TIMEOUT", "-1s", "NOTIFY_SEND_TIMEOUT"},
		{"NOTIFY_SEND_TIMEOUT", "30", "notify.send_timeout"},
		{"NOTIFY_MAX_TRIES", "0", "NOTIFY_MAX_TRIES"},
		{"NOTIFY_MAX_ELAPSED", "0", "NOTIFY_MAX_ELAPSED"},
		{"NOTIFY_INITIAL_INTERVAL", "0", "NOTIFY_INITIAL_INTERVAL"},
		{"NOTIFY_FINGERPRINT_WINDOW", "0", "NOTIFY_FINGERPRINT_WINDOW"},
		{"NOTIFY_RETENTION_LIMIT", "-1", "NOTIFY_RETENTION_LIMIT"},
		{"NOTIFY_RETENTION_INTERVAL", "-1m", "NOTIFY_RETENTION_INTERVAL"},
		{"MAXMIND_ACCOUNT_ID", "1234", "MAXMIND_LICENSE_KEY"},
		{"MAXMIND_LICENSE_KEY", "k_e=y", "MAXMIND_ACCOUNT_ID"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			for range 2 {
				c, err := load(t, noFile, map[string]string{tc.name: tc.value})
				if err == nil || !strings.Contains(err.Error(), tc.named) {
					t.Fatalf("got %v, want an error with %s", err, tc.named)
				}
				if c != nil {
					t.Fatal("a refused configuration must not get out")
				}
			}
		})
	}
}

func TestLoad_TakesTheEdgesOfWhatWorks(t *testing.T) {
	for name, values := range map[string][]string{
		"DATABASE_URL":              {"host=/var/run/postgresql user=canary"},
		"REDIS_URL":                 {"unix:///run/redis.sock"},
		"HOST":                      {"localhost", "0.0.0.0", "::"},
		"PORT":                      {"1", "65535"},
		"OTEL_SAMPLE_RATE":          {"0", "1"},
		"NOTIFY_DEDUP_TTL":          {"1ms"},
		"NOTIFY_MAX_TRIES":          {"1"},
		"NOTIFY_RETENTION_LIMIT":    {"0"},
		"NOTIFY_RETENTION_INTERVAL": {"0"},
		"MYSQL_FAKE_ADDR":           {":3306", "[::]:3306", "db:3306"},
		"MYSQL_PUBLIC_HOST":         {"db", "192.0.2.7", "2001:db8::7"},
		"PUBLIC_BASE_URL":           {"HTTP://canary:8080/below"},
	} {
		for _, value := range values {
			t.Run(name+"="+value, func(t *testing.T) {
				mustLoad(t, noFile, map[string]string{name: value})
			})
		}
	}
}

func TestLoad_TakesCapitalLetters(t *testing.T) {
	c := mustLoad(t, noFile, map[string]string{
		"APP_ENVIRONMENT": "Production",
		"LOG_LEVEL":       "WARN",
		"LOG_FORMAT":      "JSON",
	})

	if !c.IsProduction() {
		t.Errorf("got %s", c.App.Environment)
	}
	if c.Log != (LogConfig{Level: slog.LevelWarn, Format: LogFormatJSON}) {
		t.Errorf("got %+v", c.Log)
	}
}

func TestLoad_NamesEverythingThatIsWrong(t *testing.T) {
	file := configFile(t, "redis:\n  poolsize: 5\nserver:\n  prt: 9000\n")

	_, err := load(t, file, map[string]string{
		"DATABASE_URL": "nonsense", "REDIS_URL": "localhost:6379",
		"LOG_FORMAT": "xml", "NOTIFY_MAX_TRIES": "0",
		"PORT": "http", "LOG_LEVEL": "warning",
	})

	for _, name := range []string{
		"DATABASE_URL", "REDIS_URL", "LOG_FORMAT", "NOTIFY_MAX_TRIES",
		"server.port", "log.level", "redis.poolsize", "server.prt",
	} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s is missing in: %v", name, err)
		}
	}
}

func TestLoad_ProductionSendsTracesOnlyOverTLS(t *testing.T) {
	for _, endpoint := range []string{
		"collector.example.com:4317", "https://collector.example.com",
	} {
		tracing := map[string]string{
			"APP_ENVIRONMENT":             "production",
			"OTEL_ENABLED":                "true",
			"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint,
		}
		mustLoad(t, noFile, tracing)

		tracing["OTEL_INSECURE"] = "true"
		if _, err := load(t, noFile, tracing); err == nil {
			t.Error("production must refuse to send traces in plain text")
		}
	}
}

func TestLoad_RefusesACollectorItCannotReach(t *testing.T) {
	for _, endpoint := range []string{
		"collector.example.com", "collector.example.com:port",
		":4317", "grpc://collector.example.com", "http://",
	} {
		if _, err := load(t, noFile, map[string]string{
			"OTEL_ENABLED":                "true",
			"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint,
		}); err == nil {
			t.Errorf("%s was taken", endpoint)
		}
	}
}

func TestLoad_PrunesEventsEveryFiveMinutesByDefault(t *testing.T) {
	got := mustLoad(t, noFile, nil).Notify.RetentionInterval
	if got != 5*time.Minute {
		t.Fatalf("a flood is stored in full until the next sweep: "+
			"got %s, want 5m", got)
	}
}

func TestLoad_TheEnvironmentWinsOverTheFile(t *testing.T) {
	name := configFile(t, "rate_limit:\n  requests: 7\n  burst: 8\n")

	limits := mustLoad(
		t, name, map[string]string{"RATE_LIMIT_BURST": "9"},
	).RateLimit

	if limits.Requests != 7 || limits.Burst != 9 ||
		limits.Window != time.Minute {
		t.Errorf("got %+v", limits)
	}
}

func TestLoad_RefusesAFileThatCannotWork(t *testing.T) {
	for content, named := range map[string]string{
		"notify:\n  send_timout: 5s\n":      "notify.send_timout",
		"loging:\n  level: debug\n":         "loging.level",
		"notify:\n  send_timeout: 30":       "NOTIFY_SEND_TIMEOUT",
		"server:\n  request_timeout: 0s\n":  "server.request_timeout",
		"server:\n  request_timeout: 30s\n": "server.write_timeout",
		"server:\n  idle_timeout: 0s\n":     "server.idle_timeout",
		"database:\n  max_open_conns: 0\n":  "database.max_open_conns",
		"redis:\n  pool_size: 0\n":          "redis.pool_size",
		"mysql:\n  addr: \"\"\n":            "MYSQL_FAKE_ADDR",
		"log: [":                            "yaml",
	} {
		_, err := load(t, configFile(t, content), nil)
		if err == nil || !strings.Contains(err.Error(), named) {
			t.Errorf("got %v for %q, want an error with %s",
				err, content, named)
		}
	}
	if _, err := load(t, "/no/such/file", nil); err == nil {
		t.Error("a missing file must not be taken for an empty one")
	}
}

func TestLoad_TakesTheShippedFile(t *testing.T) {
	mustLoad(t, shippedFile, nil)
}

func TestLoad_LinksUseTheBaseURLUnlessTheyHaveTheirOwn(t *testing.T) {
	const base, own = "https://canary.example.com", "http://localhost:8080"
	for manageURL, want := range map[string]string{"": base, own: own} {
		got := mustLoad(t, noFile, map[string]string{
			"PUBLIC_BASE_URL": base, "CANARY_MANAGE_URL": manageURL,
		}).Canary.ManageURL
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestServerConfig_AddressWorksForIPv6AsWell(t *testing.T) {
	for host, want := range map[string]string{
		"0.0.0.0": "0.0.0.0:8080", "::": "[::]:8080",
	} {
		server := mustLoad(
			t, noFile, map[string]string{"HOST": host},
		).Server
		if got := server.Address(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestLoad_AnEmptyHostInTheFileStandsForEveryAddress(t *testing.T) {
	name := configFile(t, "server:\n  host: \"\"\n")

	if got := mustLoad(t, name, nil).Server.Address(); got != ":8080" {
		t.Errorf("got %s", got)
	}
}

func TestEnvCallbackBlankValueKeepsTheDefault(t *testing.T) {
	for name := range envKeyMap {
		for _, blank := range []string{"", "  "} {
			if key, _ := envCallback(name, blank); key != "" {
				t.Errorf("%s=%q must not overwrite %s", name, blank, key)
			}
		}
	}
}

func TestEnvCallbackScalarAndAliases(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		value   string
		wantKey string
		wantVal any
	}{
		{
			"mysql fake enabled alias",
			"MYSQL_FAKE_ENABLED",
			"true",
			"mysql.enabled",
			"true",
		},
		{
			"mysql canonical enabled",
			"MYSQL_ENABLED",
			"true",
			"mysql.enabled",
			"true",
		},
		{
			"mysql fake addr alias",
			"MYSQL_FAKE_ADDR",
			"0.0.0.0:33306",
			"mysql.addr",
			"0.0.0.0:33306",
		},
		{
			"turnstile secret alias",
			"TURNSTILE_SECRET",
			"sk",
			"turnstile.secret_key",
			"sk",
		},
		{
			"webhook private hosts",
			"WEBHOOK_ALLOW_PRIVATE_HOSTS",
			"true",
			"notify.webhook_allow_private_hosts",
			"true",
		},
		{
			"geoip directory",
			"GEOIP_DIR",
			"/srv/geoip",
			"geoip.dir",
			"/srv/geoip",
		},
		{
			"MaxMind license key",
			"MAXMIND_LICENSE_KEY",
			"k_e=y",
			"geoip.maxmind_license_key",
			"k_e=y",
		},
		{"unmapped key dropped", "SOME_RANDOM_VAR", "x", "", nil},
		{
			"blank slice dropped keeps default",
			"TRUSTED_PROXY_CIDRS",
			"",
			"",
			nil,
		},
		{
			"whitespace-only slice dropped",
			"TRUSTED_PROXY_CIDRS",
			" , ,",
			"",
			nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotKey, gotVal := envCallback(c.key, c.value)
			if gotKey != c.wantKey {
				t.Fatalf("key: got %q, want %q", gotKey, c.wantKey)
			}
			if !reflect.DeepEqual(gotVal, c.wantVal) {
				t.Fatalf("value: got %#v, want %#v", gotVal, c.wantVal)
			}
		})
	}
}

func TestEnvCallbackSliceSplitting(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  []string
	}{
		{"single", "10.0.0.0/8", []string{"10.0.0.0/8"}},
		{
			"multiple",
			"10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
			[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		},
		{
			"spaces trimmed",
			" 10.0.0.0/8 , 172.16.0.0/12 ",
			[]string{"10.0.0.0/8", "172.16.0.0/12"},
		},
		{
			"empty entries dropped",
			"10.0.0.0/8,,192.168.0.0/16,",
			[]string{"10.0.0.0/8", "192.168.0.0/16"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotKey, gotVal := envCallback("TRUSTED_PROXY_CIDRS", c.value)
			if gotKey != "server.trusted_proxy_cidrs" {
				t.Fatalf(
					"key: got %q, want %q",
					gotKey,
					"server.trusted_proxy_cidrs",
				)
			}
			got, ok := gotVal.([]string)
			if !ok {
				t.Fatalf("value type: got %T, want []string", gotVal)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("value: got %#v, want %#v", got, c.want)
			}
		})
	}
}
