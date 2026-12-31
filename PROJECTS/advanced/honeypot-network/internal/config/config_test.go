/*
©AngelaMos | 2026
config_test.go

Tests for the defaults, and for settings from the file and the environment

Two tests read the README, so its table of variables and its example for the
file have to match the code. A variable that is missing in the table goes
unnoticed.

Tests:
  Documented variables have an effect, and all documented defaults are right
  A file changes settings, and an empty or missing one changes none
  An unknown setting is refused, and the error names it and the file
  The FTP data ports are one port or a range, and anything else is an error
  SSH, Apache and PHP have versions of Ubuntu 22.04, and MySQL claims none

Connects to:
  config.go, constants.go - the code under test
  README.md - has the table and the example
*/

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

var documentedVariable = regexp.MustCompile(
	"(?m)^\\| `(HIVE_[A-Z_]+)` \\| (?:`([^`]*)` )?\\|",
)

func TestDocumentedVariablesMatchTheCode(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	require.NoError(t, err)
	rows := documentedVariable.FindAllStringSubmatch(
		string(readme), -1,
	)
	require.NotEmpty(t, rows)

	missing := filepath.Join(t.TempDir(), "none.yaml")
	for _, row := range rows {
		t.Run(row[1], func(t *testing.T) {
			t.Setenv(row[1], "0")
			cfg, err := Load(missing)
			require.NoError(t, err)
			if reflect.DeepEqual(Default(), cfg) {
				t.Error("documented, but setting it changes nothing")
			}

			t.Setenv(row[1], row[2])
			cfg, err = Load(missing)
			require.NoError(t, err)
			assert.Equal(t, Default(), cfg, "documented default")
		})
	}
}

func TestDocumentedFileHoldsTheDefaults(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	require.NoError(t, err)
	_, example, found := strings.Cut(string(readme), "```yaml\n")
	require.True(t, found)
	example, _, _ = strings.Cut(example, "```")

	cfg := Default()
	cfg.Timeouts = TimeoutConfig{}
	cfg.SSH.Timeout = 0
	cfg.Database = DatabaseConfig{DSN: cfg.Database.DSN}
	cfg.Stream = StreamConfig{URL: cfg.Stream.URL}
	decoder := yaml.NewDecoder(strings.NewReader(example))
	decoder.KnownFields(true)
	require.NoError(t, decoder.Decode(cfg))
	assert.Equal(t, Default(), cfg)
}

func TestHostKeyPathComesFromTheEnvironment(t *testing.T) {
	t.Setenv("HIVE_SSH_HOSTKEY_PATH", "/data/hostkey_ed25519")

	cfg, err := Load(filepath.Join(t.TempDir(), "none.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "/data/hostkey_ed25519", cfg.SSH.HostKeyPath)
}

func TestSettingsComeFromTheFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hive.yml")
	require.NoError(t, os.WriteFile(file, []byte(`
ssh:
  timeout: 90s
timeouts:
  login: 20s
  idle: 3m
  transfer: 2m
ftp:
  passive_ip: 203.0.113.10
  passive_ports: 40000-40003
`), 0o600))

	want := Default()
	want.SSH.Timeout = 90 * time.Second
	want.Timeouts = TimeoutConfig{
		Login:    20 * time.Second,
		Idle:     3 * time.Minute,
		Transfer: 2 * time.Minute,
	}
	want.FTP.PassiveIP = "203.0.113.10"
	want.FTP.PassivePorts = PortRange{First: 40000, Last: 40003}

	cfg, err := Load(file)
	require.NoError(t, err)
	assert.Equal(t, want, cfg)
}

func TestUnknownSettingsAreRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hive.yml")

	for content, unknown := range map[string]string{
		"http:\n  tls_enabled: true\n": "tls_enabled",
		"databse:\n  pool_max: 3\n":    "databse",
	} {
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
		_, err := Load(file)
		require.ErrorContains(t, err, unknown)
		assert.ErrorContains(t, err, file)
	}
}

func TestFileWithoutSettingsKeepsTheDefaults(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hive.yml")

	for _, content := range []string{"", "# nothing yet\n"} {
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
		cfg, err := Load(file)
		require.NoError(t, err)
		assert.Equal(t, Default(), cfg)
	}
}

func TestPortRange(t *testing.T) {
	tests := []struct {
		text string
		want PortRange
		ok   bool
	}{
		{"30100-30119", PortRange{30100, 30119}, true},
		{"30100", PortRange{30100, 30100}, true},
		{"0", PortRange{}, true},
		{"30119-30100", PortRange{}, false},
		{"30100-70000", PortRange{}, false},
		{"-5", PortRange{}, false},
		{"30100-", PortRange{}, false},
		{"ftp", PortRange{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			t.Setenv("HIVE_FTP_PASSIVE_PORTS", tt.text)
			cfg, err := Load(filepath.Join(t.TempDir(), "none.yaml"))
			if !tt.ok {
				require.ErrorContains(t, err, "HIVE_FTP_PASSIVE_PORTS")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.FTP.PassivePorts)
		})
	}
}

func TestDefaultsKeepDataBelowTheWorkingDirectory(t *testing.T) {
	cfg := Default()
	assert.True(t, filepath.IsLocal(cfg.SSH.HostKeyPath))
	assert.True(t, filepath.IsLocal(cfg.Log.ReplayDir))
}

func TestServicesImitateTheSameSystem(t *testing.T) {
	cfg := Default()
	assert.Contains(t, SSHMOTDTemplate, "Ubuntu 22.04")
	assert.Contains(t, cfg.SSH.Banner, "OpenSSH_8.9p1 Ubuntu-3ubuntu0.")
	assert.Equal(t, "Apache/2.4.52 (Ubuntu)", cfg.HTTP.ServerHeader)
	assert.Contains(t, PHPVersion, "PHP/8.1.2-1ubuntu2.")
	assert.NotContains(t, cfg.MySQL.ServerVersion, "ubuntu",
		"Ubuntu 22.04 has no package of MySQL 5.7",
	)
}

func TestEnabledServicesFollowTheConfiguration(t *testing.T) {
	cfg := Default()
	assert.Equal(t,
		[]string{"ssh", "http", "ftp", "smb", "mysql", "redis"},
		cfg.EnabledServices(),
	)

	cfg.SSH.Enabled = false
	cfg.MySQL.Enabled = false
	assert.Equal(t,
		[]string{"http", "ftp", "smb", "redis"},
		cfg.EnabledServices(),
	)
}
