/*
©AngelaMos | 2026
daemon_test.go

Tests: DaemonAnalyzer against /info responses

The fake daemon answers with the security option strings a real dockerd
sends (name=seccomp,profile=builtin), so parsing is covered as well as
the checks.

Tests:
  TestDaemon_HardenedDaemonIsClean - every checked setting in order
  TestDaemon_Seccomp - builtin, custom, unconfined, and missing profiles
  TestDaemon_UserNamespaces - remapped and rootless daemons
  TestDaemon_InsecureRegistries - one finding for each, and none for those
Docker itself allows on the same host
  TestDaemon_CgroupDriver - a daemon without one cannot limit containers
  TestDaemon_ControlsDescribeTheSetting - each finding carries its own
control and fix

Connects to:
  daemon.go - DaemonAnalyzer under test
  helpers_test.go - fake daemon shared by the package
*/

package analyzer

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/api/types/system"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func analyzeDaemon(
	t *testing.T,
	change func(info *system.Info),
) (finding.Collection, error) {
	t.Helper()

	daemon.Reset()
	daemon.ChangeInfo(change)

	client, err := docker.NewClient()
	require.NoError(t, err)
	return NewDaemonAnalyzer(client).Analyze(t.Context())
}

func withSecurityOptions(options ...string) func(info *system.Info) {
	return func(info *system.Info) { info.SecurityOptions = options }
}

func TestDaemon_HardenedDaemonIsClean(t *testing.T) {
	findings, err := analyzeDaemon(t, func(*system.Info) {})
	require.NoError(t, err)
	assert.Empty(t, findings, describe(findings))
}

func TestDaemon_Seccomp(t *testing.T) {
	testCases := []struct {
		name    string
		options []string
		want    map[finding.Severity]int
	}{
		{
			"builtin profile",
			[]string{"name=seccomp,profile=builtin", "name=userns"},
			map[finding.Severity]int{},
		},
		{
			"custom profile",
			[]string{"name=seccomp,profile=/etc/seccomp.json", "name=userns"},
			map[finding.Severity]int{},
		},
		{
			"unconfined by default",
			[]string{"name=seccomp,profile=unconfined", "name=userns"},
			map[finding.Severity]int{finding.SeverityHigh: 1},
		},
		{
			"kernel without seccomp",
			[]string{"name=userns"},
			map[finding.Severity]int{finding.SeverityMedium: 1},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := analyzeDaemon(
				t,
				withSecurityOptions(tc.options...),
			)
			require.NoError(t, err)
			assert.Equal(
				t,
				tc.want,
				findings.CountBySeverity(),
				describe(findings),
			)
		})
	}
}

func TestDaemon_UserNamespaces(t *testing.T) {
	const seccomp = "name=seccomp,profile=builtin"

	for option, want := range map[string]int{
		"name=userns":   0,
		"name=rootless": 0,
		"name=cgroupns": 1,
	} {
		findings, err := analyzeDaemon(
			t,
			withSecurityOptions(seccomp, option),
		)
		require.NoError(t, err)
		assert.Len(t, findings, want, "%s\n%s", option, describe(findings))
	}
}

func withRegistries(
	t *testing.T,
	networks string,
	names ...string,
) func(info *system.Info) {
	t.Helper()

	indexes := `"docker.io": {"Name": "docker.io", "Secure": true}`
	for _, name := range names {
		indexes += fmt.Sprintf(
			`, %q: {"Name": %q, "Secure": false}`,
			name,
			name,
		)
	}
	var service registry.ServiceConfig
	require.NoError(t, json.Unmarshal(
		fmt.Appendf(
			nil,
			`{"InsecureRegistryCIDRs": [%s], "IndexConfigs": {%s}}`,
			networks,
			indexes,
		),
		&service,
	))
	return func(info *system.Info) { info.RegistryConfig = &service }
}

func TestDaemon_InsecureRegistries(t *testing.T) {
	const stockNetworks = `"::1/128", "127.0.0.0/8"`

	for name, tc := range map[string]struct {
		change func(info *system.Info)
		want   []string
	}{
		"stock daemon": {withRegistries(t, stockNetworks), nil},
		"no registry settings": {
			func(info *system.Info) { info.RegistryConfig = nil },
			nil,
		},
		"on this host only": {
			withRegistries(
				t,
				stockNetworks,
				"localhost:5000",
				"127.0.0.1:5000",
				"[::1]:5000",
				"hubproxy.docker.internal:5555",
			),
			nil,
		},
		"on the network": {
			withRegistries(
				t,
				stockNetworks+`, "10.0.0.0/8", "0.0.0.0/0"`,
				"registry.example.com",
				"192.168.1.20:5000",
			),
			[]string{
				"0.0.0.0/0",
				"10.0.0.0/8",
				"192.168.1.20:5000",
				"registry.example.com",
			},
		},
	} {
		findings, err := analyzeDaemon(t, tc.change)
		require.NoError(t, err)

		require.Len(
			t,
			findings,
			len(tc.want),
			"%s\n%s",
			name,
			describe(findings),
		)
		for i, registry := range tc.want {
			assert.Equal(t, "CIS-2.5", findings[i].RuleID)
			assert.Equal(t, finding.SeverityHigh, findings[i].Severity)
			assert.Contains(t, findings[i].Title, ": "+registry)
		}
	}
}

func TestDaemon_CgroupDriver(t *testing.T) {
	const onWindows = ""

	for driver, want := range map[string]int{
		"systemd":  0,
		"cgroupfs": 0,
		onWindows:  0,
		"none":     1,
	} {
		findings, err := analyzeDaemon(t, func(info *system.Info) {
			info.CgroupDriver = driver
		})
		require.NoError(t, err)
		require.Len(t, findings, want, "%q\n%s", driver, describe(findings))

		for _, f := range findings {
			assert.Equal(t, "DS-CGROUP-001", f.RuleID)
			assert.Equal(t, finding.SeverityMedium, f.Severity)
			assert.Contains(t, f.Remediation, "cgroup v2 and systemd")
		}
	}
}

func TestDaemon_ControlsDescribeTheSetting(t *testing.T) {
	testCases := []struct {
		setting string
		change  func(info *system.Info)
		control string
		fix     string
	}{
		{
			"seccomp unconfined",
			withSecurityOptions(
				"name=seccomp,profile=unconfined",
				"name=userns",
			),
			"seccomp",
			"seccomp-profile",
		},
		{
			"seccomp missing",
			withSecurityOptions("name=userns"),
			"seccomp",
			"CONFIG_SECCOMP",
		},
		{
			"user namespaces off",
			withSecurityOptions("name=seccomp,profile=builtin"),
			"user namespace",
			"userns-remap",
		},
		{
			"live restore off",
			func(info *system.Info) { info.LiveRestoreEnabled = false },
			"live restore",
			"live-restore",
		},
		{
			"experimental on",
			func(info *system.Info) { info.ExperimentalBuild = true },
			"experimental",
			"experimental",
		},
		{
			"no logging",
			func(info *system.Info) { info.LoggingDriver = "none" },
			"logging",
			"log-driver",
		},
		{
			"insecure registry",
			withRegistries(t, "", "registry.example.com:5000"),
			"insecure registries",
			"insecure-registries",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.setting, func(t *testing.T) {
			findings, err := analyzeDaemon(t, tc.change)
			require.NoError(t, err)
			require.Len(t, findings, 1, describe(findings))

			f := findings[0]
			require.NotNil(t, f.CISControl)
			assert.Equal(t, "CIS-"+f.CISControl.ID, f.RuleID)
			assert.Contains(t, f.CISControl.Title, tc.control)
			assert.Contains(t, f.Remediation, tc.fix)
		})
	}
}
