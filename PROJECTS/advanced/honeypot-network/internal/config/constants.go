/*
©AngelaMos | 2026
constants.go

Tool metadata and default values for all honeypot services

Keeps most port numbers, banners, limits, and timeouts in one place.
Some packages have values of their own, such as the time windows in
detector.go and the page sizes in router.go. Service banners are chosen
to match real-world versions that avoid common honeypot fingerprinting
signatures. The kernel in the SSH greeting also stands in commands.go
and filesystem.go (sshd) and in commands.go (redisd), and ToolVersion is
the same number as Version in types.go and banner.go. No test compares
them.
*/

package config

import "time"

const (
	ToolName    = "hive"
	ToolVersion = "0.1.0"
	ToolVendor  = "CarterPerez-dev"
)

const (
	DefaultSSHPort   = 2222
	DefaultHTTPPort  = 8080
	DefaultFTPPort   = 2121
	DefaultSMBPort   = 4450
	DefaultMySQLPort = 3307
	DefaultRedisPort = 6380
	DefaultAPIPort   = 8000
	DefaultAPIHost   = "127.0.0.1"

	DefaultFTPPassiveFirst = 21280
	DefaultFTPPassiveLast  = 21299
)

const (
	SSHBanner   = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
	HTTPServer  = "Apache/2.4.52 (Ubuntu)"
	PHPVersion  = "PHP/8.1.2-1ubuntu2.19"
	FTPBanner   = "220 ProFTPD 1.3.8b Server ready."
	MySQLBanner = "5.7.42"
	RedisBanner = "7.0.11"
	SMBDialect  = "SMB 2.1"
)

const (
	DefaultHostname = "ubuntu-server"
	DefaultDomain   = "internal.local"
	DefaultMOTD     = "Welcome to Ubuntu 22.04.4 LTS"
)

const SSHMOTDTemplate = "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n\r\n" +
	" * Documentation:  https://help.ubuntu.com\r\n" +
	" * Management:     https://landscape.canonical.com\r\n" +
	" * Support:        https://ubuntu.com/pro\r\n\r\n" +
	"  System information as of %s\r\n\r\n" +
	"  System load:  0.08              Processes:             142\r\n" +
	"  Usage of /:   21.3%% of 39.25GB   Users logged in:       1\r\n" +
	"  Memory usage: 28%%               IPv4 address for eth0: 10.0.2.15\r\n" +
	"  Swap usage:   0%%\r\n\r\n" +
	"Last login: %s from 10.0.2.2\r\n"

const SchemaVersion = 1

const (
	DefaultDBPoolMin         = 2
	DefaultDBPoolMax         = 10
	DefaultDBTimeout         = 30 * time.Second
	DefaultDBIdleTimeout     = 5 * time.Minute
	DefaultDBRetryInterval   = time.Second
	DefaultDBCloseTimeout    = 2 * time.Second
	DefaultDBAbandonTimeout  = 30 * time.Second
	DefaultDBProbeIdle       = 10 * time.Second
	DefaultDBProbeInterval   = 5 * time.Second
	DefaultDBProbeCount      = 3
	DefaultPartitionMonths   = 3
	DefaultPartitionInterval = 24 * time.Hour
)

const (
	DefaultRedisStreamKey     = "honeypot:events"
	DefaultRedisMaxLen        = 100000
	DefaultRedisTTL           = 24 * time.Hour
	DefaultStreamDrainTimeout = time.Second
)

const (
	DefaultRateLimitBurst    = 10
	DefaultRateLimitInterval = time.Second
	DefaultRateLimitCleanup  = 10 * time.Minute
)

const (
	DefaultEventRate  = 50
	DefaultEventBurst = 200
	DefaultEventUnit  = 4 << 10
)

const (
	DefaultMaxLineLength    = 8 << 10
	DefaultMaxPathLength    = 4 << 10
	DefaultMaxRecordingSize = 1 << 20
	DefaultMaxIndexedSize   = 2 << 10
	DefaultMaxQueuedBytes   = 32 << 20
	DefaultMaxSSHSessions   = 10
	DefaultMaxConnections   = 10
)

const (
	DefaultMaxUploadSize   = 1 << 20
	DefaultSessionTimeout  = 30 * time.Minute
	DefaultLoginTimeout    = time.Minute
	DefaultIdleTimeout     = 5 * time.Minute
	DefaultTransferTimeout = time.Minute
	DefaultShutdownTimeout = 10 * time.Second
	DefaultAPIDrainTimeout = 2 * time.Second
	DefaultAPIAnswerLimit  = 10 * time.Second
	DefaultAPIHealthLimit  = 2 * time.Second
	DefaultAPIOutageLog    = time.Minute
	DefaultReadTimeout     = 30 * time.Second
	DefaultWriteTimeout    = 30 * time.Second
)

const (
	DefaultEventBusBuffer     = 10000
	DefaultProcessorWorkers   = 4
	DefaultStorageWorkers     = 4
	DefaultDropReportInterval = 10 * time.Second
)

const (
	DBIP            = "DB-IP"
	DBIPCity        = "dbip-city-lite"
	DBIPASN         = "dbip-asn-lite"
	DBIPDownloadURL = "https://download.db-ip.com/free/%s-%s.mmdb.gz"

	MaxMind     = "MaxMind"
	MaxMindCity = "GeoLite2-City"
	MaxMindASN  = "GeoLite2-ASN"
)

const (
	DefaultGeoIPMaxAge          = 30 * 24 * time.Hour
	DefaultGeoIPCheckInterval   = time.Hour
	DefaultGeoIPDownloadTimeout = 30 * time.Minute
	DefaultGeoIPStartupWait     = 30 * time.Second
	DefaultMaxGeoIPSize         = 1 << 30
)

const (
	DefaultReplayDir   = "data/replays"
	DefaultGeoIPDir    = "data/geoip"
	DefaultHostKeyPath = "data/hostkey_ed25519"
	DefaultConfigPath  = "config.yaml"
)

const (
	TopicAll        = "all"
	TopicAuth       = "auth"
	TopicCommand    = "command"
	TopicConnect    = "connect"
	TopicDisconnect = "disconnect"
	TopicScan       = "scan"
	TopicExploit    = "exploit"
	TopicFile       = "file"
)
