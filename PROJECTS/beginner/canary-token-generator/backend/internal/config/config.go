/*
©AngelaMos | 2026
config.go

Settings of the backend, from defaults, a YAML file and the environment

Load reads them in this order, so the environment wins. A variable only counts
if envKeyMap lists it and it is not blank. Links to the manage page use the
base URL unless they have one of their own. A value that cannot work, such as a
rate limit of 0, is an error and is never replaced by a default, and so is a
name in the file that no setting has. The error names all that is wrong at once.

Key exports:
  Config, Load - All settings, and the function that reads them
  Config.IsProduction - Whether only encrypted connections are good enough
  LogFormatJSON - The format of the log that is not plain text

Connects to:
  main.go (canary) - calls Load() and hands out the settings
  server.go, database.go, redis.go, telemetry.go, headers.go - take their part
  deployment_test.go - compares envKeyMap with the Compose files
*/

package config

import (
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"github.com/redis/go-redis/v9"
)

const (
	LogFormatJSON = "json"
	logFormatText = "text"

	environmentDevelopment = "development"
	environmentProduction  = "production"

	defaultTimeout = "30s"
	shortestTime   = time.Millisecond
)

const (
	keyTrustedProxyCIDRs  = "server.trusted_proxy_cidrs"
	keyCanaryBaseURL      = "canary.base_url"
	keyTurnstileSecretKey = "turnstile.secret_key"
	keyMySQLEnabled       = "mysql.enabled"
	keyMySQLAddr          = "mysql.addr"
	keyOtelEndpoint       = "otel.endpoint"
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
	RequestTimeout    time.Duration `koanf:"request_timeout"`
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
	Level  slog.Level `koanf:"level"`
	Format string     `koanf:"format"`
}

type OtelConfig struct {
	Endpoint    string  `koanf:"endpoint"`
	ServiceName string  `koanf:"service_name"`
	Enabled     bool    `koanf:"enabled"`
	Insecure    bool    `koanf:"insecure"`
	SampleRate  float64 `koanf:"sample_rate"`
}

func Load(configPath string) (*Config, error) {
	k := koanf.New(".")

	if err := loadDefaults(k); err != nil {
		return nil, fmt.Errorf("load defaults: %w", err)
	}

	var found complaints
	if configPath != "" {
		if err := found.loadFile(k, configPath); err != nil {
			return nil, fmt.Errorf("load config file: %w", err)
		}
	}

	if err := k.Load(
		env.ProviderWithValue("", ".", envCallback),
		nil,
	); err != nil {
		return nil, fmt.Errorf("load env vars: %w", err)
	}

	cfg := &Config{}
	if err := k.Unmarshal("", cfg); err != nil {
		found = append(found, err.Error())
	}

	cfg.App.Environment = strings.ToLower(cfg.App.Environment)
	cfg.Log.Format = strings.ToLower(cfg.Log.Format)
	if cfg.Canary.ManageURL == "" {
		cfg.Canary.ManageURL = cfg.Canary.BaseURL
	}

	found.validate(cfg)
	if len(found) > 0 {
		return nil, fmt.Errorf("validate config: %s", strings.Join(found, "; "))
	}

	return cfg, nil
}

func (found *complaints) loadFile(k *koanf.Koanf, configPath string) error {
	settings := koanf.New(".")
	if err := settings.Load(
		file.Provider(configPath),
		yaml.Parser(),
	); err != nil {
		return err
	}
	for _, key := range settings.Keys() {
		found.unless(k.Exists(key), "there is no setting "+key)
	}
	return k.Merge(settings)
}

func loadDefaults(k *koanf.Koanf) error {
	defaults := map[string]any{
		"app.name":        "Canary Token Generator",
		"app.version":     "1.0.0",
		"app.environment": environmentDevelopment,

		"server.host":             "0.0.0.0",
		"server.port":             8080,
		"server.read_timeout":     defaultTimeout,
		"server.write_timeout":    defaultTimeout,
		"server.request_timeout":  "12s",
		"server.idle_timeout":     "120s",
		"server.shutdown_timeout": "15s",
		keyTrustedProxyCIDRs: []string{
			"127.0.0.1/32",
			"::1/128",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},

		"database.url":                "",
		"database.max_open_conns":     25,
		"database.max_idle_conns":     5,
		"database.conn_max_lifetime":  "1h",
		"database.conn_max_idle_time": "30m",

		"redis.url":            "",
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
		"log.format": LogFormatJSON,

		"otel.enabled":      false,
		keyOtelEndpoint:     "",
		"otel.insecure":     false,
		"otel.sample_rate":  0.1,
		"otel.service_name": "canary-token-generator",

		keyCanaryBaseURL:    "http://localhost:8080",
		"canary.manage_url": "",

		keyTurnstileSecretKey: "",
		"operator.token":      "",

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
	"OTEL_ENDPOINT":                keyOtelEndpoint,
	"OTEL_EXPORTER_OTLP_ENDPOINT":  keyOtelEndpoint,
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

type complaints []string

func (found *complaints) unless(holds bool, complaint string) {
	if !holds {
		*found = append(*found, complaint)
	}
}

func (found *complaints) validate(c *Config) {
	found.checkService(c)
	found.checkTimes(c)
	found.checkAddresses(c)
	found.checkTracing(c)
}

func (found *complaints) checkService(c *Config) {
	found.unless(
		c.Database.MaxOpenConns > 0, "database.max_open_conns must be above 0",
	)
	found.unless(c.Redis.PoolSize > 0, "redis.pool_size must be above 0")
	found.unless(
		c.IsProduction() || c.App.Environment == environmentDevelopment,
		"APP_ENVIRONMENT must be development or production",
	)
	found.unless(
		c.Log.Format == LogFormatJSON || c.Log.Format == logFormatText,
		"LOG_FORMAT must be json or text",
	)
	found.unless(
		!c.CORS.AllowCredentials ||
			!slices.Contains(c.CORS.AllowedOrigins, "*"),
		"cors.allowed_origins must not have a * with cors.allow_credentials",
	)
	limits := c.RateLimit
	found.unless(
		min(
			limits.Requests, limits.Burst,
			limits.CreateMinRate, limits.CreateMinBurst,
			limits.CreateHourRate, limits.CreateHourBurst,
		) > 0,
		"every RATE_LIMIT_* setting must be above 0",
	)
	found.unless(c.Notify.MaxTries > 0, "NOTIFY_MAX_TRIES must be above 0")
	found.unless(
		c.Notify.RetentionLimit >= 0,
		"NOTIFY_RETENTION_LIMIT must not be below 0",
	)
	found.unless(
		(c.GeoIP.MaxMindAccountID == "") == (c.GeoIP.MaxMindLicenseKey == ""),
		"MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY only work together",
	)
}

func (found *complaints) checkTimes(c *Config) {
	for _, limit := range []struct {
		name  string
		value time.Duration
	}{
		{"server.read_timeout", c.Server.ReadTimeout},
		{"server.write_timeout", c.Server.WriteTimeout},
		{"server.request_timeout", c.Server.RequestTimeout},
		{"server.idle_timeout", c.Server.IdleTimeout},
		{"server.shutdown_timeout", c.Server.ShutdownTimeout},
		{"RATE_LIMIT_WINDOW", c.RateLimit.Window},
		{"NOTIFY_DEDUP_TTL", c.Notify.DedupTTL},
		{"NOTIFY_SEND_TIMEOUT", c.Notify.SendTimeout},
		{"NOTIFY_MAX_ELAPSED", c.Notify.MaxElapsed},
		{"NOTIFY_INITIAL_INTERVAL", c.Notify.InitialInterval},
		{"NOTIFY_FINGERPRINT_WINDOW", c.Notify.FingerprintWindow},
	} {
		found.unless(
			limit.value >= shortestTime,
			fmt.Sprintf("%s must be at least %s", limit.name, shortestTime),
		)
	}
	found.unless(
		c.Server.RequestTimeout < c.Server.WriteTimeout,
		"server.request_timeout must be shorter than server.write_timeout",
	)
	found.unless(
		c.Notify.RetentionInterval == 0 ||
			c.Notify.RetentionInterval >= shortestTime,
		"NOTIFY_RETENTION_INTERVAL must be 0 or at least "+
			shortestTime.String(),
	)
}

func (found *complaints) checkAddresses(c *Config) {
	const (
		host       = " must be a name or an IP address, without a port"
		port       = " must be from 1 to 65535"
		webAddress = " must be an address like https://canary.example.com"
	)
	found.unless(
		isDatabaseAddress(c.Database.URL),
		"DATABASE_URL must be an address like "+
			"postgres://user:password@host:5432/name, "+
			"and a file that it names must be readable",
	)
	found.unless(
		isRedisAddress(c.Redis.URL),
		"REDIS_URL must be an address like redis://host:6379/0",
	)
	found.unless(c.Server.Host == "" || isHost(c.Server.Host), "HOST"+host)
	found.unless(isPort(c.Server.Port), "PORT"+port)
	found.unless(
		!slices.ContainsFunc(c.Server.TrustedProxyCIDRs, isNoNetwork),
		"TRUSTED_PROXY_CIDRS must be networks like 172.16.0.0/12",
	)
	found.unless(isWebAddress(c.Canary.BaseURL), "PUBLIC_BASE_URL"+webAddress)
	found.unless(
		isWebAddress(c.Canary.ManageURL), "CANARY_MANAGE_URL"+webAddress,
	)
	found.unless(
		isWebAddress(c.Notify.TelegramAPIBase),
		"NOTIFY_TELEGRAM_API_BASE"+webAddress,
	)
	found.unless(
		isListenAddress(c.MySQL.Addr),
		"MYSQL_FAKE_ADDR must be an address with a port, like 0.0.0.0:3306",
	)
	found.unless(isHost(c.MySQL.PublicHost), "MYSQL_PUBLIC_HOST"+host)
	found.unless(isPort(c.MySQL.PublicPort), "MYSQL_PUBLIC_PORT"+port)
}

func (found *complaints) checkTracing(c *Config) {
	found.unless(
		c.Otel.SampleRate >= 0 && c.Otel.SampleRate <= 1,
		"OTEL_SAMPLE_RATE must be from 0 to 1",
	)
	if !c.Otel.Enabled {
		return
	}
	found.unless(
		isCollector(c.Otel.Endpoint),
		"OTEL_ENABLED needs OTEL_EXPORTER_OTLP_ENDPOINT, "+
			"as host:port or as a URL",
	)
	found.unless(
		!c.IsProduction() || !c.Otel.Insecure,
		"OTEL_INSECURE must be false in production",
	)
}

func isDatabaseAddress(address string) bool {
	_, err := pgx.ParseConfig(address)
	return address != "" && err == nil
}

func isRedisAddress(address string) bool {
	_, err := redis.ParseURL(address)
	return err == nil
}

func isPort(port int) bool {
	return port > 0 && port <= math.MaxUint16
}

func isNoNetwork(cidr string) bool {
	_, err := netip.ParsePrefix(cidr)
	return err != nil
}

func isHost(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil || host != "" && !strings.ContainsAny(host, ":/@ ")
}

func isWebAddress(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && u.RawQuery == "" && u.Fragment == ""
}

func isCollector(endpoint string) bool {
	if strings.Contains(endpoint, "://") {
		return isWebAddress(endpoint)
	}
	host, ok := cutPort(endpoint)
	return ok && isHost(host)
}

func isListenAddress(address string) bool {
	host, ok := cutPort(address)
	return ok && (host == "" || isHost(host))
}

func cutPort(address string) (host string, ok bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", false
	}
	number, err := strconv.Atoi(port)
	return host, err == nil && isPort(number)
}

func (c *Config) IsProduction() bool {
	return c.App.Environment == environmentProduction
}

func (s *ServerConfig) Address() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}
