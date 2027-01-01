/*
©AngelaMos | 2026
config_test.go

Tests: which options a scan accepts and what it looks at by default

Tests:
  TestValidate_UnknownValues - a typo is an error that names the flag, the
value, and what it could have been
  TestValidate_Workers - a scan needs at least one
  TestValidate_KnownValues - every target and every severity, in any case
  TestValidate_IncludePatternNeedsContainers - asking for a container in a
scan that looks at none
  TestShouldScan_Defaults - the whole host, or nothing but the given files

Connects to:
  config.go - under test
*/

package config

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidate_UnknownValues(t *testing.T) {
	for _, tc := range []struct {
		flag, value, choice string
		configure           func(cfg *Config, value string)
	}{
		{"--fail-on", "critcal", "critical", func(cfg *Config, value string) {
			cfg.FailOn = value
		}},
		{"--severity", "hgih", "high", func(cfg *Config, value string) {
			cfg.Severity = []string{"critical", value}
		}},
		{"--target", "imagez", "images", func(cfg *Config, value string) {
			cfg.Targets = []string{"containers", value}
		}},
	} {
		cfg := New()
		tc.configure(cfg, tc.value)

		err := cfg.Validate()
		if assert.Error(t, err, tc.flag) {
			assert.Contains(t, err.Error(), tc.flag)
			assert.Contains(t, err.Error(), `"`+tc.value+`"`)
			assert.Contains(t, err.Error(), tc.choice)
		}
	}
}

func TestValidate_Workers(t *testing.T) {
	cfg := New()
	for workers, isValid := range map[int]bool{
		-5: false, 0: false, 1: true, MaxWorkers: true, MaxWorkers + 1: true,
	} {
		cfg.Workers = workers
		err := cfg.Validate()
		if isValid {
			assert.NoError(t, err, "%d workers", workers)
			continue
		}
		want := fmt.Sprintf("--workers %d: choose a number from 1", workers)
		assert.ErrorContains(t, err, want)
	}
}

func TestValidate_KnownValues(t *testing.T) {
	cfg := New()
	cfg.Targets = []string{"all", "containers", "Daemon", "IMAGES", " all"}
	cfg.Severity = []string{"info", "low", "Medium", "HIGH", " critical"}
	assert.NoError(t, cfg.Validate())

	for _, severity := range []string{"", "info", "Low", "CRITICAL"} {
		cfg.FailOn = severity
		assert.NoError(t, cfg.Validate(), severity)
	}
}

func TestValidate_IncludePatternNeedsContainers(t *testing.T) {
	for _, tc := range []struct {
		targets, files []string
		isValid        bool
	}{
		{nil, nil, true},
		{[]string{"containers"}, []string{"Dockerfile"}, true},
		{[]string{"all"}, []string{"Dockerfile"}, true},
		{nil, []string{"Dockerfile"}, false},
		{[]string{"images", "daemon"}, nil, false},
	} {
		cfg := New()
		cfg.Targets, cfg.Files = tc.targets, tc.files

		cfg.ExcludeContainers = []string{"web"}
		assert.NoError(t, cfg.Validate(), "%v %v", tc.targets, tc.files)

		cfg.IncludeContainers = []string{"web"}
		err := cfg.Validate()
		if tc.isValid {
			assert.NoError(t, err, "%v %v", tc.targets, tc.files)
			continue
		}
		assert.ErrorContains(t, err, "--target containers")
	}
}

func TestShouldScan_Defaults(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		targets, files             []string
		containers, daemon, images bool
	}{
		{"no options", nil, nil, true, true, true},
		{"files only", nil, []string{"Dockerfile"}, false, false, false},
		{"one target", []string{"daemon"}, nil, false, true, false},
		{"upper case", []string{"Daemon"}, nil, false, true, false},
		{"list with a space", []string{" ALL"}, nil, true, true, true},
		{
			"files and a target",
			[]string{"images"},
			[]string{"Dockerfile"},
			false,
			false,
			true,
		},
		{
			"files and the host",
			[]string{"all"},
			[]string{"Dockerfile"},
			true,
			true,
			true,
		},
	} {
		cfg := New()
		cfg.Files = tc.files
		if tc.targets != nil {
			cfg.Targets = tc.targets
		}

		assert.Equal(t, tc.containers, cfg.ShouldScanContainers(), tc.name)
		assert.Equal(t, tc.daemon, cfg.ShouldScanDaemon(), tc.name)
		assert.Equal(t, tc.images, cfg.ShouldScanImages(), tc.name)

		scansHost := tc.containers || tc.daemon || tc.images
		assert.Equal(t, scansHost, cfg.NeedsDocker(), tc.name)
	}
}
