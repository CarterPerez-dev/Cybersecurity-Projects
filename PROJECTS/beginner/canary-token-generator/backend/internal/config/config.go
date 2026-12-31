/*
©AngelaMos | 2026
config.go

Settings of the backend, from defaults, a YAML file and the environment

Load reads them in this order, so the environment wins. A variable only counts
if envKeyMap lists it and it is not blank. Links to the manage page use the
base URL unless they have one of their own. The backend does not start with a
missing database URL, a rate limit of 0 or another mistake that validate knows.

Key exports:
  Config, Load - All settings, and the function that reads them

Connects to:
  main.go (canary) - calls Load() and hands out the settings
  server.go, database.go, redis.go, telemetry.go, headers.go - take their part
  deployment_test.go - compares envKeyMap with the Compose files
*/

package config

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

const defaultCanaryBaseURL = "http://localhost:8080"

const defaultTimeout = "30s"

const (
	keyTrustedProxyCIDRs  = "server.trusted_proxy_cidrs"
	keyCanaryBaseURL      = "canary.base_url"
	keyTurnstileSecretKey = "turnstile.secret_key"
	keyMySQLEnabled       = "mysql.enabled"
	keyMySQLAddr          = "mysql.addr"
)

type Config struct {
	App       AppConfig       `koanf:"app"`
	Server    ServerConfig    `koanf:"server"`
	Database  DatabaseConfig  `koanf:"database"`
	Redis     RedisConfig     `koanf:"redis"`
	RateLimit RateLimitConfig `koanf:"rate_limit"`
	CORS      CORSConfig      `koanf:"cors"`
	Log       LogConfig       `koanf:"log"`
	Otel      OtelConfig      `koanf:"otel"`
	Canary    CanaryConfig    `koanf:"canary"`
	Turnstile TurnstileConfig `koanf:"turnstile"`
	MySQL     MySQLConfig     `koanf:"mysql"`
	Notify    NotifyConfig    `koanf:"notify"`
	Operator  OperatorConfig  `koanf:"operator"`
	GeoIP     GeoIPConfig     `koanf:"geoip"`
}

type OperatorConfig struct {
	Token string `koanf:"token"`
}

type GeoIPConfig struct {
	Dir               string `koanf:"dir"`
	MaxMindAccountID  string `koanf:"maxmind_account_id"`
	MaxMindLicenseKey string `koanf:"maxmind_license_key"`
}

type NotifyConfig struct {
	DedupTTL                 time.Duration `koanf:"dedup_ttl"`
	SendTimeout              time.Duration `koanf:"send_timeout"`
	MaxTries                 uint          `koanf:"max_tries"`
	MaxElapsed               time.Duration `koanf:"max_elapsed"`
	InitialInterval          time.Duration `koanf:"initial_interval"`
	RetentionInterval        time.Duration `koanf:"retention_interval"`
	RetentionLimit           int           `koanf:"retention_limit"`
	WebhookHMACSecret        string        `koanf:"webhook_hmac_secret"`
	WebhookAllowPrivateHosts bool          `koanf:"webhook_allow_private_hosts"`
	TelegramAPIBase          string        `koanf:"telegram_api_base"`
	FingerprintWindow        time.Duration `koanf:"fingerprint_window"`
}

type CanaryConfig struct {
	BaseURL   string `koanf:"base_url"`
	ManageURL string `koanf:"manage_url"`
}

type TurnstileConfig struct {
	SecretKey string `koanf:"secret_key"`
}

type MySQLConfig struct {
	Enabled    bool   `koanf:"enabled"`
	Addr       string `koanf:"addr"`
	PublicHost string `koanf:"public_host"`
	PublicPort int    `koanf:"public_port"`
}

type AppConfig struct {
	Name        string `koanf:"name"`
	Version     string `koanf:"version"`
	Environment string `koanf:"environment"`
}

type ServerConfig struct {
	Host              string        `koanf:"host"`
	Port              int           `koanf:"port"`
	ReadTimeout       time.Duration `koanf:"read_timeout"`
	WriteTimeout      time.Duration `koanf:"write_timeout"`
	IdleTimeout       time.Duration `koanf:"idle_timeout"`
	ShutdownTimeout   time.Duration `koanf:"shutdown_timeout"`
	TrustedProxyCIDRs []string      `koanf:"trusted_proxy_cidrs"`
}

type DatabaseConfig struct {
	URL             string        `koanf:"url"`
	MaxOpenConns    int           `koanf:"max_open_conns"`
	MaxIdleConns    int           `koanf:"max_idle_conns"`
	ConnMaxLifetime time.Duration `koanf:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `koanf:"conn_max_idle_time"`
}

type RedisConfig struct {
	URL          string `koanf:"url"`
	PoolSize     int    `koanf:"pool_size"`
	MinIdleConns int    `koanf:"min_idle_conns"`
}

type RateLimitConfig struct {
	Requests        int           `koanf:"requests"`
	Window          time.Duration `koanf:"window"`
	Burst           int           `koanf:"burst"`
	CreateMinRate   int           `koanf:"create_min_rate"`
	CreateMinBurst  int           `koanf:"create_min_burst"`
	CreateHourRate  int           `koanf:"create_hour_rate"`
	CreateHourBurst int           `koanf:"create_hour_burst"`
}

type CORSConfig struct {
	AllowedOrigins   []string `koanf:"allowed_origins"`
	AllowedMethods   []string `koanf:"allowed_methods"`
	AllowedHeaders   []string `koanf:"allowed_headers"`
	AllowCredentials bool     `koanf:"allow_credentials"`
	MaxAge           int      `koanf:"max_age"`
}

type LogConfig struct {
	Level  string `koanf:"level"`
	Format string `koanf:"format"`
}

type OtelConfig struct {
	Endpoint    string  `koanf:"endpoint"`
	ServiceName string  `koanf:"service_name"`
	Enabled     bool    `koanf:"enabled"`
	Insecure    bool    `koanf:"insecure"`
	SampleRate  float64 `koanf:"sample_rate"`
}

var (
	cfg  *Config
	once sync.Once
)

func Load(configPath string) (*Config, error) {
	var loadErr error

	once.Do(func() {
		k := koanf.New(".")

		if err := loadDefaults(k); err != nil {
			loadErr = fmt.Errorf("load defaults: %w", err)
			return
		}

		if configPath != "" {
			if err := k.Load(
				file.Provider(configPath),
				yaml.Parser(),
			); err != nil {
				loadErr = fmt.Errorf("load config file: %w", err)
				return
			}
		}

		if err := k.Load(
			env.ProviderWithValue("", ".", envCallback),
			nil,
		); err != nil {
			loadErr = fmt.Errorf("load env vars: %w", err)
			return
		}

		cfg = &Config{}
		if err := k.Unmarshal("", cfg); err != nil {
			loadErr = fmt.Errorf("unmarshal config: %w", err)
			return
		}

		if cfg.Canary.ManageURL == "" ||
			cfg.Canary.ManageURL == defaultCanaryBaseURL {
			cfg.Canary.ManageURL = cfg.Canary.BaseURL
		}

		if err := validate(cfg); err != nil {
			loadErr = fmt.Errorf("validate config: %w", err)
			return
		}
	})

	if loadErr != nil {
		return nil, loadErr
	}

	return cfg, nil
}

func Get() *Config {
	if cfg == nil {
		panic("config not loaded: call Load() first")
	}
	return cfg
}

func loadDefaults(k *koanf.Koanf) error {
	defaults := map[string]any{
		"app.name":        "Canary Token Generator",
		"app.version":     "1.0.0",
		"app.environment": "development",

		"server.host":             "0.0.0.0",
		"server.port":             8080,
		"server.read_timeout":     defaultTimeout,
		"server.write_timeout":    defaultTimeout,
		"server.idle_timeout":     "120s",
		"server.shutdown_timeout": "15s",
		keyTrustedProxyCIDRs: []string{
			"127.0.0.1/32",
			"::1/128",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},

		"database.max_open_conns":     25,
		"database.max_idle_conns":     5,
		"database.conn_max_lifetime":  "1h",
		"database.conn_max_idle_time": "30m",

		"redis.pool_size":      10,
		"redis.min_idle_conns": 5,

		"rate_limit.requests":          100,
		"rate_limit.window":            "1m",
		"rate_limit.burst":             20,
		"rate_limit.create_min_rate":   5,
		"rate_limit.create_min_burst":  5,
		"rate_limit.create_hour_rate":  20,
		"rate_limit.create_hour_burst": 5,

		"cors.allowed_origins": []string{"http://localhost:3000"},
		"cors.allowed_methods": []string{
			"GET",
			"POST",
			"PUT",
			"PATCH",
			"DELETE",
			"OPTIONS",
		},
		"cors.allowed_headers": []string{
			"Accept",
			"Authorization",
			"Content-Type",
			"X-Request-ID",
		},
		"cors.allow_credentials": true,
		"cors.max_age":           300,

		"log.level":  "info",
		"log.format": "json",

		"otel.enabled":      false,
		"otel.insecure":     false,
		"otel.sample_rate":  0.1,
		"otel.service_name": "canary-token-generator",

		keyCanaryBaseURL:    defaultCanaryBaseURL,
		"canary.manage_url": defaultCanaryBaseURL,

		keyTurnstileSecretKey: "",

		keyMySQLEnabled:     false,
		keyMySQLAddr:        "0.0.0.0:3306",
		"mysql.public_host": "localhost",
		"mysql.public_port": 3306,

		"notify.dedup_ttl":                   "15m",
		"notify.send_timeout":                defaultTimeout,
		"notify.max_tries":                   3,
		"notify.max_elapsed":                 defaultTimeout,
		"notify.initial_interval":            "500ms",
		"notify.retention_interval":          "5m",
		"notify.retention_limit":             100,
		"notify.webhook_hmac_secret":         "",
		"notify.webhook_allow_private_hosts": false,
		"notify.telegram_api_base":           "https://api.telegram.org",
		"notify.fingerprint_window":          defaultTimeout,

		"operator.token": "",

		"geoip.dir":                 "/data",
		"geoip.maxmind_account_id":  "",
		"geoip.maxmind_license_key": "",
	}

	for key, value := range defaults {
		if err := k.Set(key, value); err != nil {
			return fmt.Errorf("set default %s: %w", key, err)
		}
	}

	return nil
}

var envKeyMap = map[string]string{
	"DATABASE_URL":                 "database.url",
	"REDIS_URL":                    "redis.url",
	"APP_ENVIRONMENT":              "app.environment",
	"HOST":                         "server.host",
	"PORT":                         "server.port",
	"LOG_LEVEL":                    "log.level",
	"LOG_FORMAT":                   "log.format",
	"RATE_LIMIT_REQUESTS":          "rate_limit.requests",
	"RATE_LIMIT_WINDOW":            "rate_limit.window",
	"RATE_LIMIT_BURST":             "rate_limit.burst",
	"OTEL_ENDPOINT":                "otel.endpoint",
	"OTEL_EXPORTER_OTLP_ENDPOINT":  "otel.endpoint",
	"OTEL_SERVICE_NAME":            "otel.service_name",
	"OTEL_ENABLED":                 "otel.enabled",
	"OTEL_INSECURE":                "otel.insecure",
	"OTEL_SAMPLE_RATE":             "otel.sample_rate",
	"CANARY_BASE_URL":              keyCanaryBaseURL,
	"PUBLIC_BASE_URL":              keyCanaryBaseURL,
	"CANARY_MANAGE_URL":            "canary.manage_url",
	"TRUSTED_PROXY_CIDRS":          keyTrustedProxyCIDRs,
	"TURNSTILE_SECRET_KEY":         keyTurnstileSecretKey,
	"TURNSTILE_SECRET":             keyTurnstileSecretKey,
	"MYSQL_ENABLED":                keyMySQLEnabled,
	"MYSQL_FAKE_ENABLED":           keyMySQLEnabled,
	"MYSQL_ADDR":                   keyMySQLAddr,
	"MYSQL_FAKE_ADDR":              keyMySQLAddr,
	"MYSQL_PUBLIC_HOST":            "mysql.public_host",
	"MYSQL_PUBLIC_PORT":            "mysql.public_port",
	"RATE_LIMIT_CREATE_MIN_RATE":   "rate_limit.create_min_rate",
	"RATE_LIMIT_CREATE_MIN_BURST":  "rate_limit.create_min_burst",
	"RATE_LIMIT_CREATE_HOUR_RATE":  "rate_limit.create_hour_rate",
	"RATE_LIMIT_CREATE_HOUR_BURST": "rate_limit.create_hour_burst",
	"NOTIFY_DEDUP_TTL":             "notify.dedup_ttl",
	"NOTIFY_SEND_TIMEOUT":          "notify.send_timeout",
	"NOTIFY_MAX_TRIES":             "notify.max_tries",
	"NOTIFY_MAX_ELAPSED":           "notify.max_elapsed",
	"NOTIFY_INITIAL_INTERVAL":      "notify.initial_interval",
	"NOTIFY_RETENTION_INTERVAL":    "notify.retention_interval",
	"NOTIFY_RETENTION_LIMIT":       "notify.retention_limit",
	"WEBHOOK_HMAC_SECRET":          "notify.webhook_hmac_secret",
	"WEBHOOK_ALLOW_PRIVATE_HOSTS":  "notify.webhook_allow_private_hosts",
	"NOTIFY_TELEGRAM_API_BASE":     "notify.telegram_api_base",
	"NOTIFY_FINGERPRINT_WINDOW":    "notify.fingerprint_window",
	"OPERATOR_TOKEN":               "operator.token",
	"GEOIP_DIR":                    "geoip.dir",
	"MAXMIND_ACCOUNT_ID":           "geoip.maxmind_account_id",
	"MAXMIND_LICENSE_KEY":          "geoip.maxmind_license_key",
}

var envSliceKeys = map[string]struct{}{
	keyTrustedProxyCIDRs: {},
}

func envKeyReplacer(s string) string {
	if mapped, ok := envKeyMap[s]; ok {
		return mapped
	}
	return ""
}

func envCallback(key, value string) (string, any) {
	mapped := envKeyReplacer(key)
	if mapped == "" || strings.TrimSpace(value) == "" {
		return "", nil
	}
	if _, isSlice := envSliceKeys[mapped]; isSlice {
		parts := strings.Split(value, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) == 0 {
			return "", nil
		}
		return mapped, out
	}
	return mapped, value
}

func validate(c *Config) error {
	if c.Database.URL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}

	if c.Redis.URL == "" {
		return fmt.Errorf("REDIS_URL is required")
	}

	if c.CORS.AllowCredentials {
		for _, origin := range c.CORS.AllowedOrigins {
			if origin == "*" {
				return fmt.Errorf(
					"CORS wildcard '*' cannot be used with AllowCredentials",
				)
			}
		}
	}

	if c.App.Environment == "production" {
		if c.Otel.Enabled && c.Otel.Insecure {
			return fmt.Errorf("OTEL_INSECURE must be false in production")
		}
	}

	if c.Server.ReadTimeout <= 0 {
		return fmt.Errorf("server.read_timeout must be positive")
	}

	if c.Server.WriteTimeout <= 0 {
		return fmt.Errorf("server.write_timeout must be positive")
	}

	limits := c.RateLimit
	if limits.Window <= 0 || min(
		limits.Requests, limits.Burst,
		limits.CreateMinRate, limits.CreateMinBurst,
		limits.CreateHourRate, limits.CreateHourBurst,
	) <= 0 {
		return fmt.Errorf("every RATE_LIMIT_* setting must be positive")
	}

	if c.Notify.DedupTTL < time.Millisecond {
		return fmt.Errorf(
			"NOTIFY_DEDUP_TTL must be at least 1ms, Redis counts in milliseconds",
		)
	}

	if c.Notify.SendTimeout <= 0 {
		return fmt.Errorf("NOTIFY_SEND_TIMEOUT must be positive")
	}

	return nil
}

func (c *Config) IsProduction() bool {
	return c.App.Environment == "production"
}

func (c *Config) IsDevelopment() bool {
	return c.App.Environment == "development"
}

func (s *ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", s.Host, s.Port)
}
