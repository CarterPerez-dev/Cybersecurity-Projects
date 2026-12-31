/*
©AngelaMos | 2026
config.go

Configuration loading and validation for the hive honeypot network

Loads configuration from a YAML file with environment variable
overrides using the HIVE_ prefix. Each honeypot service has its
own sub-config controlling port, enabled state, and protocol-specific
options. Default() returns a fully populated config suitable for
local development. In the file, a setting that does not exist is an
error, because ignoring it would leave its author believing that it
works. The environment is not checked like that. An unknown name and a
port that is not a number are ignored, and a service is off when its
ENABLED variable has any other value than true or 1. The exception is
HIVE_FTP_PASSIVE_PORTS, where a value that is neither a port nor a range
of ports is an error as well.
*/

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CarterPerez-dev/hive/pkg/types"
)

type Config struct {
	Sensor   SensorConfig   `yaml:"sensor"`
	Timeouts TimeoutConfig  `yaml:"timeouts"`
	SSH      SSHConfig      `yaml:"ssh"`
	HTTP     HTTPConfig     `yaml:"http"`
	FTP      FTPConfig      `yaml:"ftp"`
	SMB      SMBConfig      `yaml:"smb"`
	MySQL    MySQLConfig    `yaml:"mysql"`
	Redis    RedisConfig    `yaml:"redis"`
	Database DatabaseConfig `yaml:"database"`
	Stream   StreamConfig   `yaml:"stream"`
	API      APIConfig      `yaml:"api"`
	GeoIP    GeoIPConfig    `yaml:"geoip"`
	Log      LogConfig      `yaml:"log"`
}

type SensorConfig struct {
	ID       string `yaml:"id"`
	Hostname string `yaml:"hostname"`
	Region   string `yaml:"region"`
}

type TimeoutConfig struct {
	Login    time.Duration `yaml:"login"`
	Idle     time.Duration `yaml:"idle"`
	Transfer time.Duration `yaml:"transfer"`
}

type SSHConfig struct {
	Enabled     bool          `yaml:"enabled"`
	Port        int           `yaml:"port"`
	Banner      string        `yaml:"banner"`
	HostKeyPath string        `yaml:"host_key_path"`
	Hostname    string        `yaml:"hostname"`
	Timeout     time.Duration `yaml:"timeout"`
}

type HTTPConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Port         int    `yaml:"port"`
	ServerHeader string `yaml:"server_header"`
}

type FTPConfig struct {
	Enabled      bool      `yaml:"enabled"`
	Port         int       `yaml:"port"`
	Banner       string    `yaml:"banner"`
	PassiveIP    string    `yaml:"passive_ip"`
	PassivePorts PortRange `yaml:"passive_ports"`
}

type PortRange struct {
	First int
	Last  int
}

func (r *PortRange) UnmarshalText(text []byte) error {
	first, last, isRange := strings.Cut(string(text), "-")
	if !isRange {
		last = first
	}

	low, lowErr := strconv.ParseUint(first, 10, 16)
	high, highErr := strconv.ParseUint(last, 10, 16)
	if lowErr != nil || highErr != nil || low > high {
		return fmt.Errorf("%q is not a port or a range of ports", text)
	}

	*r = PortRange{First: int(low), Last: int(high)}
	return nil
}

type SMBConfig struct {
	Enabled bool `yaml:"enabled"`
	Port    int  `yaml:"port"`
}

type MySQLConfig struct {
	Enabled       bool   `yaml:"enabled"`
	Port          int    `yaml:"port"`
	ServerVersion string `yaml:"server_version"`
}

type RedisConfig struct {
	Enabled       bool   `yaml:"enabled"`
	Port          int    `yaml:"port"`
	ServerVersion string `yaml:"server_version"`
}

type DatabaseConfig struct {
	DSN         string        `yaml:"dsn"`
	PoolMin     int           `yaml:"pool_min"`
	PoolMax     int           `yaml:"pool_max"`
	ConnTimeout time.Duration `yaml:"conn_timeout"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
}

type StreamConfig struct {
	URL       string `yaml:"url"`
	StreamKey string `yaml:"stream_key"`
	MaxLen    int64  `yaml:"max_len"`
	Password  string `yaml:"password"`
}

type APIConfig struct {
	Host         string        `yaml:"host"`
	Port         int           `yaml:"port"`
	CORSOrigins  []string      `yaml:"cors_origins"`
	ReadTimeout  time.Duration `yaml:"read_timeout"`
	WriteTimeout time.Duration `yaml:"write_timeout"`
}

type GeoIPConfig struct {
	Dir string `yaml:"dir"`
}

type LogConfig struct {
	Level      string `yaml:"level"`
	JSONFormat bool   `yaml:"json_format"`
	ReplayDir  string `yaml:"replay_dir"`
}

func Default() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = DefaultHostname
	}

	return &Config{
		Sensor: SensorConfig{
			ID:       "hive-01",
			Hostname: hostname,
			Region:   "local",
		},
		Timeouts: TimeoutConfig{
			Login:    DefaultLoginTimeout,
			Idle:     DefaultIdleTimeout,
			Transfer: DefaultTransferTimeout,
		},
		SSH: SSHConfig{
			Enabled:     true,
			Port:        DefaultSSHPort,
			Banner:      SSHBanner,
			HostKeyPath: DefaultHostKeyPath,
			Hostname:    DefaultHostname,
			Timeout:     DefaultSessionTimeout,
		},
		HTTP: HTTPConfig{
			Enabled:      true,
			Port:         DefaultHTTPPort,
			ServerHeader: HTTPServer,
		},
		FTP: FTPConfig{
			Enabled: true,
			Port:    DefaultFTPPort,
			Banner:  FTPBanner,
			PassivePorts: PortRange{
				First: DefaultFTPPassiveFirst,
				Last:  DefaultFTPPassiveLast,
			},
		},
		SMB: SMBConfig{
			Enabled: true,
			Port:    DefaultSMBPort,
		},
		MySQL: MySQLConfig{
			Enabled:       true,
			Port:          DefaultMySQLPort,
			ServerVersion: MySQLBanner,
		},
		Redis: RedisConfig{
			Enabled:       true,
			Port:          DefaultRedisPort,
			ServerVersion: RedisBanner,
		},
		Database: DatabaseConfig{
			DSN:         "postgres://hive:hive@localhost:53743/hive?sslmode=disable",
			PoolMin:     DefaultDBPoolMin,
			PoolMax:     DefaultDBPoolMax,
			ConnTimeout: DefaultDBTimeout,
			IdleTimeout: DefaultDBIdleTimeout,
		},
		Stream: StreamConfig{
			URL:       "redis://localhost:16329",
			StreamKey: DefaultRedisStreamKey,
			MaxLen:    DefaultRedisMaxLen,
		},
		API: APIConfig{
			Host: DefaultAPIHost,
			Port: DefaultAPIPort,
			CORSOrigins: []string{
				"http://localhost:5173",
				"http://localhost:3000",
			},
			ReadTimeout:  DefaultReadTimeout,
			WriteTimeout: DefaultWriteTimeout,
		},
		GeoIP: GeoIPConfig{
			Dir: DefaultGeoIPDir,
		},
		Log: LogConfig{
			Level:      "info",
			JSONFormat: true,
			ReplayDir:  DefaultReplayDir,
		},
	}
}

func Load(path string) (*Config, error) {
	cfg := Default()

	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	err = decoder.Decode(cfg)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := os.Getenv("HIVE_SENSOR_ID"); v != "" {
		cfg.Sensor.ID = v
	}
	if v := os.Getenv("HIVE_SENSOR_REGION"); v != "" {
		cfg.Sensor.Region = v
	}
	if v := os.Getenv("HIVE_DATABASE_URL"); v != "" {
		cfg.Database.DSN = v
	}
	if v := os.Getenv("HIVE_REDIS_URL"); v != "" {
		cfg.Stream.URL = v
	}
	if v := os.Getenv("HIVE_REDIS_PASSWORD"); v != "" {
		cfg.Stream.Password = v
	}
	if v := os.Getenv("HIVE_GEOIP_DIR"); v != "" {
		cfg.GeoIP.Dir = v
	}
	if v := os.Getenv("HIVE_SSH_HOSTKEY_PATH"); v != "" {
		cfg.SSH.HostKeyPath = v
	}
	if v := os.Getenv("HIVE_LOG_LEVEL"); v != "" {
		cfg.Log.Level = v
	}
	if v := os.Getenv("HIVE_REPLAY_DIR"); v != "" {
		cfg.Log.ReplayDir = v
	}
	if v := os.Getenv("HIVE_API_HOST"); v != "" {
		cfg.API.Host = v
	}
	if v := os.Getenv("HIVE_CORS_ORIGINS"); v != "" {
		cfg.API.CORSOrigins = strings.Split(v, ",")
	}
	if v := os.Getenv("HIVE_FTP_PASSIVE_IP"); v != "" {
		cfg.FTP.PassiveIP = v
	}
	if v := os.Getenv("HIVE_FTP_PASSIVE_PORTS"); v != "" {
		err := cfg.FTP.PassivePorts.UnmarshalText([]byte(v))
		if err != nil {
			return fmt.Errorf("HIVE_FTP_PASSIVE_PORTS: %w", err)
		}
	}

	applyPortOverride("HIVE_SSH_PORT", &cfg.SSH.Port)
	applyPortOverride("HIVE_HTTP_PORT", &cfg.HTTP.Port)
	applyPortOverride("HIVE_FTP_PORT", &cfg.FTP.Port)
	applyPortOverride("HIVE_SMB_PORT", &cfg.SMB.Port)
	applyPortOverride("HIVE_MYSQL_PORT", &cfg.MySQL.Port)
	applyPortOverride("HIVE_REDIS_PORT", &cfg.Redis.Port)
	applyPortOverride("HIVE_API_PORT", &cfg.API.Port)

	applyBoolOverride("HIVE_SSH_ENABLED", &cfg.SSH.Enabled)
	applyBoolOverride("HIVE_HTTP_ENABLED", &cfg.HTTP.Enabled)
	applyBoolOverride("HIVE_FTP_ENABLED", &cfg.FTP.Enabled)
	applyBoolOverride("HIVE_SMB_ENABLED", &cfg.SMB.Enabled)
	applyBoolOverride("HIVE_MYSQL_ENABLED", &cfg.MySQL.Enabled)
	applyBoolOverride("HIVE_REDIS_ENABLED", &cfg.Redis.Enabled)

	return nil
}

func applyPortOverride(envKey string, target *int) {
	if v := os.Getenv(envKey); v != "" {
		if port, err := strconv.Atoi(v); err == nil {
			*target = port
		}
	}
}

func applyBoolOverride(envKey string, target *bool) {
	if v := os.Getenv(envKey); v != "" {
		*target = v == "true" || v == "1"
	}
}

func (c *Config) Addr(port int) string {
	return fmt.Sprintf(":%d", port)
}

func (c *Config) EnabledServices() []string {
	var names []string
	for _, svc := range []struct {
		kind    types.ServiceType
		enabled bool
	}{
		{types.ServiceSSH, c.SSH.Enabled},
		{types.ServiceHTTP, c.HTTP.Enabled},
		{types.ServiceFTP, c.FTP.Enabled},
		{types.ServiceSMB, c.SMB.Enabled},
		{types.ServiceMySQL, c.MySQL.Enabled},
		{types.ServiceRedis, c.Redis.Enabled},
	} {
		if svc.enabled {
			names = append(names, svc.kind.String())
		}
	}
	return names
}
