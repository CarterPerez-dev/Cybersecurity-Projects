/*
©AngelaMos | 2026
config.go

Settings of the backend, from defaults, a YAML file and the environment

Load reads them in this order, so the environment wins. Only the variables in
envKeyMap count. The Radar collector is turned off without a token, and the one
for IODA while Radar is on. Settings that cannot work, such as a missing
database URL, are an error. LoadServer only reads where the server listens, for
the health check of the container. That one also works without the YAML file, in
case its command does not name it.

Key exports:
  Config, Load - All settings, and the function that reads them
  LoadServer - The part about the server alone, which needs no database URL
  CollectorsConfig - Which collectors run, how often and with which keys

Connects to:
  main.go, create_admin.go - call Load() with the path of config.yaml
  server.go, database.go, redis.go, telemetry.go - take their part of it
  jwt.go, headers.go - take JWTConfig and CORSConfig
*/

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

const (
	envProduction  = "production"
	envDevelopment = "development"

	defaultAccessTokenTTL     = "15m"
	defaultRansomwareInterval = "30m"
	defaultGDELTInterval      = "15m"

	loopback    = "127.0.0.1"
	schemePlain = "http"
	schemeTLS   = "https"
)

type Config struct {
	App           AppConfig           `koanf:"app"`
	Server        ServerConfig        `koanf:"server"`
	Database      DatabaseConfig      `koanf:"database"`
	Redis         RedisConfig         `koanf:"redis"`
	JWT           JWTConfig           `koanf:"jwt"`
	RateLimit     RateLimitConfig     `koanf:"rate_limit"`
	CORS          CORSConfig          `koanf:"cors"`
	Log           LogConfig           `koanf:"log"`
	Otel          OtelConfig          `koanf:"otel"`
	Collectors    CollectorsConfig    `koanf:"collectors"`
	Notifications NotificationsConfig `koanf:"notifications"`
}

type CollectorsConfig struct {
	DShield    SourceConfig    `koanf:"dshield"`
	IODA       SourceConfig    `koanf:"ioda"`
	CFRadar    CFRadarConfig   `koanf:"cfradar"`
	CVE        CVEConfig       `koanf:"cve"`
	KEV        SourceConfig    `koanf:"kev"`
	Ransomware SourceConfig    `koanf:"ransomware"`
	GreyNoise  GreyNoiseConfig `koanf:"greynoise"`
	AbuseIPDB  AbuseIPDBConfig `koanf:"abuseipdb"`
	Coinbase   CoinbaseConfig  `koanf:"coinbase"`
	USGS       SourceConfig    `koanf:"usgs"`
	SWPC       SWPCConfig      `koanf:"swpc"`
	Wikipedia  SourceConfig    `koanf:"wikipedia"`
	GDELT      SourceConfig    `koanf:"gdelt"`
	ISS        ISSConfig       `koanf:"iss"`
}

type SourceConfig struct {
	Enabled  bool          `koanf:"enabled"`
	Interval time.Duration `koanf:"interval"`
}

type CFRadarConfig struct {
	Enabled       bool          `koanf:"enabled"`
	Interval      time.Duration `koanf:"interval"`
	BearerToken   string        `koanf:"bearer_token"`
	MinConfidence int           `koanf:"min_confidence"`
}

type CVEConfig struct {
	Enabled      bool          `koanf:"enabled"`
	Interval     time.Duration `koanf:"interval"`
	EPSSInterval time.Duration `koanf:"epss_interval"`
	NVDAPIKey    string        `koanf:"nvd_api_key"`
}

type GreyNoiseConfig struct {
	Enabled bool   `koanf:"enabled"`
	APIKey  string `koanf:"api_key"`
}

type AbuseIPDBConfig struct {
	Enabled bool   `koanf:"enabled"`
	APIKey  string `koanf:"api_key"`
}

type CoinbaseConfig struct {
	Enabled    bool          `koanf:"enabled"`
	URL        string        `koanf:"url"`
	ProductIDs []string      `koanf:"product_ids"`
	Throttle   time.Duration `koanf:"throttle"`
}

type SWPCConfig struct {
	Enabled      bool          `koanf:"enabled"`
	FastInterval time.Duration `koanf:"fast_interval"`
	SlowInterval time.Duration `koanf:"slow_interval"`
}

type ISSConfig struct {
	Enabled          bool          `koanf:"enabled"`
	PositionInterval time.Duration `koanf:"position_interval"`
	TLEInterval      time.Duration `koanf:"tle_interval"`
}

type AppConfig struct {
	Name        string `koanf:"name"`
	Version     string `koanf:"version"`
	Environment string `koanf:"environment"`
	PublicURL   string `koanf:"public_url"`
}

type NotificationsConfig struct {
	EncryptionKey string `koanf:"encryption_key"`
}

type ServerConfig struct {
	Host             string        `koanf:"host"`
	Port             int           `koanf:"port"`
	ReadTimeout      time.Duration `koanf:"read_timeout"`
	WriteTimeout     time.Duration `koanf:"write_timeout"`
	RequestTimeout   time.Duration `koanf:"request_timeout"`
	IdleTimeout      time.Duration `koanf:"idle_timeout"`
	ShutdownTimeout  time.Duration `koanf:"shutdown_timeout"`
	TrustedProxyHops int           `koanf:"trusted_proxy_hops"`
	WSMaxConnsPerIP  int           `koanf:"ws_max_conns_per_ip"`
	WSMaxSubscribers int           `koanf:"ws_max_subscribers"`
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

type JWTConfig struct {
	PrivateKeyPath     string        `koanf:"private_key_path"`
	AccessTokenExpire  time.Duration `koanf:"access_token_expire"`
	RefreshTokenExpire time.Duration `koanf:"refresh_token_expire"`
	Issuer             string        `koanf:"issuer"`
	Audience           string        `koanf:"audience"`
}

type RateLimitConfig struct {
	Requests int           `koanf:"requests"`
	Window   time.Duration `koanf:"window"`
	Burst    int           `koanf:"burst"`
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

func Load(configPath string) (*Config, error) {
	cfg, err := read(configPath)
	if err != nil {
		return nil, err
	}

	radar := &cfg.Collectors.CFRadar
	radar.Enabled = radar.Enabled && radar.BearerToken != ""
	cfg.Collectors.IODA.Enabled = cfg.Collectors.IODA.Enabled && !radar.Enabled

	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return cfg, nil
}

func LoadServer(configPath string) (ServerConfig, error) {
	cfg, err := read(configPath)
	if errors.Is(err, fs.ErrNotExist) {
		cfg, err = read("")
	}
	if err != nil {
		return ServerConfig{}, err
	}
	return cfg.Server, nil
}

func read(configPath string) (*Config, error) {
	k := koanf.New(".")

	if err := loadDefaults(k); err != nil {
		return nil, fmt.Errorf("load defaults: %w", err)
	}

	if configPath != "" {
		if err := k.Load(
			file.Provider(configPath),
			yaml.Parser(),
		); err != nil {
			return nil, fmt.Errorf("load config file: %w", err)
		}
	}

	if err := k.Load(
		env.Provider("", ".", envKeyReplacer),
		nil,
	); err != nil {
		return nil, fmt.Errorf("load env vars: %w", err)
	}

	cfg := &Config{}
	if err := k.Unmarshal("", cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	return cfg, nil
}

func loadDefaults(k *koanf.Koanf) error {
	defaults := map[string]any{
		"app.name":        "Go Backend",
		"app.version":     "1.0.0",
		"app.environment": envDevelopment,

		"server.host":                "0.0.0.0",
		"server.port":                8080,
		"server.read_timeout":        "30s",
		"server.write_timeout":       "30s",
		"server.request_timeout":     "12s",
		"server.idle_timeout":        "120s",
		"server.shutdown_timeout":    "15s",
		"server.trusted_proxy_hops":  0,
		"server.ws_max_conns_per_ip": 25,
		"server.ws_max_subscribers":  5000,

		"database.max_open_conns":     25,
		"database.max_idle_conns":     5,
		"database.conn_max_lifetime":  "1h",
		"database.conn_max_idle_time": "30m",

		"redis.pool_size":      10,
		"redis.min_idle_conns": 5,

		"jwt.access_token_expire":  defaultAccessTokenTTL,
		"jwt.refresh_token_expire": "168h",
		"jwt.issuer":               "go-backend",
		"jwt.audience":             "go-backend-api",
		"jwt.private_key_path":     "keys/private.pem",

		"rate_limit.requests": 100,
		"rate_limit.window":   "1m",
		"rate_limit.burst":    60,

		"cors.allowed_origins": []string{"http://localhost:3000"},
		"cors.allowed_methods": []string{
			"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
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
		"otel.insecure":     true,
		"otel.sample_rate":  0.1,
		"otel.service_name": "go-backend",

		"collectors.dshield.enabled":        true,
		"collectors.dshield.interval":       "1h",
		"collectors.ioda.enabled":           true,
		"collectors.ioda.interval":          "10m",
		"collectors.cfradar.enabled":        true,
		"collectors.cfradar.interval":       "5m",
		"collectors.cfradar.min_confidence": 7,
		"collectors.cve.enabled":            true,
		"collectors.cve.interval":           "5m",
		"collectors.cve.epss_interval":      "6h",
		"collectors.kev.enabled":            true,
		"collectors.kev.interval":           "1h",
		"collectors.ransomware.enabled":     true,
		"collectors.ransomware.interval":    defaultRansomwareInterval,
		"collectors.greynoise.enabled":      true,
		"collectors.abuseipdb.enabled":      true,
		"collectors.coinbase.enabled":       true,
		"collectors.coinbase.url":           "wss://advanced-trade-ws.coinbase.com",
		"collectors.coinbase.product_ids":   []string{"BTC-USD", "ETH-USD"},
		"collectors.coinbase.throttle":      "250ms",
		"collectors.usgs.enabled":           true,
		"collectors.usgs.interval":          "1m",
		"collectors.swpc.enabled":           true,
		"collectors.swpc.fast_interval":     "1m",
		"collectors.swpc.slow_interval":     "3h",
		"collectors.wikipedia.enabled":      true,
		"collectors.wikipedia.interval":     "5m",
		"collectors.gdelt.enabled":          true,
		"collectors.gdelt.interval":         defaultGDELTInterval,
		"collectors.iss.enabled":            true,
		"collectors.iss.position_interval":  "10s",
		"collectors.iss.tle_interval":       "24h",
	}

	for key, value := range defaults {
		if err := k.Set(key, value); err != nil {
			return fmt.Errorf("set default %s: %w", key, err)
		}
	}

	return nil
}

var envKeyMap = map[string]string{
	"DATABASE_URL":                "database.url",
	"REDIS_URL":                   "redis.url",
	"APP_ENVIRONMENT":             "app.environment",
	"HOST":                        "server.host",
	"PORT":                        "server.port",
	"TRUSTED_PROXY_HOPS":          "server.trusted_proxy_hops",
	"WS_MAX_CONNS_PER_IP":         "server.ws_max_conns_per_ip",
	"WS_MAX_SUBSCRIBERS":          "server.ws_max_subscribers",
	"LOG_LEVEL":                   "log.level",
	"LOG_FORMAT":                  "log.format",
	"JWT_PRIVATE_KEY_PATH":        "jwt.private_key_path",
	"JWT_ACCESS_TOKEN_EXPIRE":     "jwt.access_token_expire",
	"JWT_REFRESH_TOKEN_EXPIRE":    "jwt.refresh_token_expire",
	"JWT_ISSUER":                  "jwt.issuer",
	"JWT_AUDIENCE":                "jwt.audience",
	"RATE_LIMIT_REQUESTS":         "rate_limit.requests",
	"RATE_LIMIT_WINDOW":           "rate_limit.window",
	"RATE_LIMIT_BURST":            "rate_limit.burst",
	"OTEL_ENDPOINT":               "otel.endpoint",
	"OTEL_EXPORTER_OTLP_ENDPOINT": "otel.endpoint",
	"OTEL_SERVICE_NAME":           "otel.service_name",
	"OTEL_ENABLED":                "otel.enabled",
	"OTEL_INSECURE":               "otel.insecure",
	"OTEL_SAMPLE_RATE":            "otel.sample_rate",
	"NVD_API_KEY":                 "collectors.cve.nvd_api_key",
	"CF_RADAR_TOKEN":              "collectors.cfradar.bearer_token",
	"COINBASE_ENABLED":            "collectors.coinbase.enabled",
	"GREYNOISE_API_KEY":           "collectors.greynoise.api_key",
	"ABUSEIPDB_API_KEY":           "collectors.abuseipdb.api_key",
	"NOTIFICATION_ENCRYPTION_KEY": "notifications.encryption_key",
	"PUBLIC_URL":                  "app.public_url",
}

func envKeyReplacer(s string) string {
	if mapped, ok := envKeyMap[s]; ok {
		return mapped
	}
	return ""
}

func validate(c *Config) error {
	if c.App.Environment != envProduction &&
		c.App.Environment != envDevelopment {
		return fmt.Errorf(
			"APP_ENVIRONMENT is %q, expected %s or %s",
			c.App.Environment,
			envProduction,
			envDevelopment,
		)
	}

	if c.Database.URL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}

	if c.Redis.URL == "" {
		return fmt.Errorf("REDIS_URL is required")
	}

	if c.JWT.PrivateKeyPath == "" {
		return fmt.Errorf("JWT_PRIVATE_KEY_PATH is required")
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

	return errors.Join(
		validateDurations(c), validateRateLimit(c), validateTracing(c))
}

func validateDurations(c *Config) error {
	var failures []error
	for name, d := range map[string]time.Duration{
		"server.read_timeout":      c.Server.ReadTimeout,
		"server.write_timeout":     c.Server.WriteTimeout,
		"server.request_timeout":   c.Server.RequestTimeout,
		"JWT_ACCESS_TOKEN_EXPIRE":  c.JWT.AccessTokenExpire,
		"JWT_REFRESH_TOKEN_EXPIRE": c.JWT.RefreshTokenExpire,
	} {
		if d <= 0 {
			failures = append(failures,
				fmt.Errorf("%s is %s, but has to be positive", name, d))
		}
	}
	for name, d := range map[string]time.Duration{
		"database.conn_max_lifetime":  c.Database.ConnMaxLifetime,
		"database.conn_max_idle_time": c.Database.ConnMaxIdleTime,
	} {
		if d < 0 {
			failures = append(failures,
				fmt.Errorf("%s is %s, but no limit is 0", name, d))
		}
	}
	if c.Server.RequestTimeout >= c.Server.WriteTimeout {
		failures = append(failures, fmt.Errorf(
			"server.request_timeout is %s, but nothing can be sent after "+
				"server.write_timeout, which is %s",
			c.Server.RequestTimeout, c.Server.WriteTimeout))
	}
	return errors.Join(failures...)
}

func validateRateLimit(c *Config) error {
	var failures []error
	for name, requests := range map[string]int{
		"RATE_LIMIT_REQUESTS": c.RateLimit.Requests,
		"RATE_LIMIT_BURST":    c.RateLimit.Burst,
	} {
		if requests < 1 {
			failures = append(failures, fmt.Errorf(
				"%s is %d, but has to be positive", name, requests))
		}
	}
	return errors.Join(failures...)
}

func validateTracing(c *Config) error {
	if !c.Otel.Enabled {
		return nil
	}
	_, isEncrypted, err := c.Otel.Target()
	if err != nil {
		return err
	}
	if c.IsProduction() && !isEncrypted {
		return errors.New("in production OTEL_INSECURE must be false, " +
			"and OTEL_EXPORTER_OTLP_ENDPOINT must not begin with http://")
	}
	if c.Otel.SampleRate < 0 || c.Otel.SampleRate > 1 {
		return fmt.Errorf("OTEL_SAMPLE_RATE is %g, expected 0 to 1",
			c.Otel.SampleRate)
	}
	return nil
}

func (c *Config) IsProduction() bool {
	return c.App.Environment == envProduction
}

func (s *ServerConfig) Address() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

func (s *ServerConfig) LocalAddress() string {
	host := s.Host
	if ip, err := netip.ParseAddr(host); host == "" ||
		err == nil && ip.IsUnspecified() {
		host = loopback
	}
	return net.JoinHostPort(host, strconv.Itoa(s.Port))
}

func (o OtelConfig) Target() (address string, isEncrypted bool, err error) {
	scheme, address, hasScheme := strings.Cut(o.Endpoint, "://")
	if !hasScheme {
		scheme, address = schemeTLS, o.Endpoint
		if o.Insecure {
			scheme = schemePlain
		}
	}
	address = strings.TrimSuffix(address, "/")
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil || host == "" ||
		scheme != schemePlain && scheme != schemeTLS {
		return "", false, fmt.Errorf(
			"OTEL_EXPORTER_OTLP_ENDPOINT is %q, expected a host and a port "+
				"such as localhost:4317 or https://collector.example.com:4317",
			o.Endpoint)
	}
	return address, scheme == schemeTLS, nil
}
