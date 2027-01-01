/*
©AngelaMos | 2026
config_test.go

Tests for the defaults, the checks and the environment variables

withDefaults builds a Config from the defaults and a few settings. None of these
tests calls Load, which reads only once in a process.

Tests:
  Production can send traces, but not without TLS
  Events are pruned every five minutes by default, and a limit of 0 is allowed
  Limits and times that cannot work are refused, and the error names them
  A blank variable keeps the default, and an unknown one is ignored
  Aliases lead to the same setting, and TRUSTED_PROXY_CIDRS becomes a list

Connects to:
  config.go - the code under test
  deployment_test.go - uses withDefaults() as well
*/

package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knadh/koanf/v2"
)

func withDefaults(t *testing.T, settings map[string]any) *Config {
	t.Helper()
	k := koanf.New(".")
	if err := loadDefaults(k); err != nil {
		t.Fatal(err)
	}
	for key, value := range settings {
		if err := k.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	c := &Config{}
	if err := k.Unmarshal("", c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDefaultsAllowTracingInProduction(t *testing.T) {
	c := withDefaults(t, map[string]any{
		"app.environment": "production",
		"database.url":    "postgres://canary@postgres/canary",
		"redis.url":       "redis://redis:6379/0",
		"otel.enabled":    true,
		"otel.endpoint":   "collector.example.com:4317",
	})
	if err := validate(c); err != nil {
		t.Fatalf("OTEL_ENABLED alone must be enough: %v", err)
	}

	c.Otel.Insecure = true
	if err := validate(c); err == nil {
		t.Fatal("production must refuse to send traces in plain text")
	}
}

func TestDefaultsPruneEventsEveryFiveMinutes(t *testing.T) {
	got := withDefaults(t, nil).Notify.RetentionInterval
	if got != 5*time.Minute {
		t.Fatalf("a flood is stored in full until the next sweep: "+
			"got %s, want 5m", got)
	}
}

func withSetting(t *testing.T, key, value string) *Config {
	t.Helper()
	return withDefaults(t, map[string]any{
		"database.url": "postgres://canary@postgres/canary",
		"redis.url":    "redis://redis:6379/0",
		key:            value,
	})
}

func TestValidateRefusesValuesThatCannotWork(t *testing.T) {
	for _, tc := range []struct{ key, value, named string }{
		{"rate_limit.requests", "0", "RATE_LIMIT_"},
		{"rate_limit.window", "0", "RATE_LIMIT_"},
		{"rate_limit.burst", "0", "RATE_LIMIT_"},
		{"rate_limit.create_min_rate", "0", "RATE_LIMIT_"},
		{"rate_limit.create_min_burst", "0", "RATE_LIMIT_"},
		{"rate_limit.create_hour_rate", "0", "RATE_LIMIT_"},
		{"rate_limit.create_hour_burst", "0", "RATE_LIMIT_"},
		{"notify.dedup_ttl", "0", "NOTIFY_DEDUP_TTL"},
		{"notify.dedup_ttl", "-5m", "NOTIFY_DEDUP_TTL"},
		{"notify.dedup_ttl", "999us", "NOTIFY_DEDUP_TTL"},
		{"notify.send_timeout", "0", "NOTIFY_SEND_TIMEOUT"},
		{"notify.send_timeout", "-1s", "NOTIFY_SEND_TIMEOUT"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			err := validate(withSetting(t, tc.key, tc.value))
			if err == nil || !strings.Contains(err.Error(), tc.named) {
				t.Fatalf("got %v, want a refusal that names %s", err, tc.named)
			}
		})
	}
}

func TestValidateTakesARetentionLimitOfZero(t *testing.T) {
	c := withSetting(t, "notify.retention_limit", "0")
	if err := validate(c); err != nil {
		t.Fatalf("0 means that every event is kept: %v", err)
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
