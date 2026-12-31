/*
© AngelaMos | 2026
container_test.go

Tests: ContainerAnalyzer detection logic against JSON inspect fixtures

Verifies that analyzeContainer correctly flags privileged mode, critical
and high-severity capabilities, Docker socket mounts, sensitive path
mounts, host namespace modes, missing resource limits, and writable
root filesystem. Also confirms that nothing is wrong with a secure
fixture. The default and unconfined fixtures are what docker inspect prints
for a container started without security options and for one with its
confinement switched off. An empty ContainerAnalyzer does not know the
defaults of the daemon. The names below leave out TestContainerAnalyzer_,
which every test starts with.

Tests:
  PrivilegedContainer - all dangerous flags detected
  SecureContainer - a hardened container has no finding
  DefaultContainer - Docker's own AppArmor and seccomp profiles are not
reported as missing
  UnconfinedContainer - disabled profiles and all capabilities detected
  AppArmor - only an unconfined profile is a finding
  Seccomp - a named profile, whichever it is, does not depend on the daemon
  NoNewPrivileges - every spelling Docker accepts
  DaemonWideNoNewPrivileges, DaemonWideSeccomp - the daemon's default applies
until a container overrides it, and a missing one counts as no protection
  AllCapabilities - ALL in every spelling is critical
  RuntimeSockets - each finding names its socket
  Limits - settings that limit nothing do not count
  OnlyBindMountsExposeTheHost - volumes are not host paths
  TargetInfo - finding target type, name, and ID correct
  CategoryAndRemediation - CIS links and remediation present
  Comparison - privileged vs secure severity distribution

Connects to:
  container.go - tests analyzeContainer() directly
  finding.go - asserts on Severity constants and RuleID values
*/

package analyzer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/system"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func loadContainerJSON(
	t *testing.T,
	filename string,
) container.InspectResponse {
	t.Helper()

	path := filepath.Join(
		"..",
		"..",
		"tests",
		"testdata",
		"containers",
		filename,
	)
	data, err := os.ReadFile(path)
	require.NoError(t, err, "Failed to read container JSON file")

	var ctr container.InspectResponse
	err = json.Unmarshal(data, &ctr)
	require.NoError(t, err, "Failed to unmarshal container JSON")

	return ctr
}

func TestContainerAnalyzer_PrivilegedContainer(t *testing.T) {
	container := loadContainerJSON(t, "privileged-container.json")

	analyzer := &ContainerAnalyzer{}
	findings := analyzer.analyzeContainer(container)

	t.Run("detects privileged mode", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.5" {
				found = true
				assert.Equal(t, finding.SeverityCritical, f.Severity)
				assert.Contains(t, f.Target.Name, "dangerous-container")
				break
			}
		}
		assert.True(t, found, "Should detect privileged: true")
	})

	t.Run("detects critical capabilities", func(t *testing.T) {
		criticalCaps := []string{"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"}
		for _, capName := range criticalCaps {
			found := false
			for _, f := range findings {
				if containsIgnoreCase(f.Title, capName) {
					found = true
					assert.Equal(t, finding.SeverityCritical, f.Severity,
						"Capability %s should be CRITICAL", capName)
					break
				}
			}
			assert.True(t, found, "Should detect capability %s", capName)
		}
	})

	t.Run("detects high severity capabilities", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if containsIgnoreCase(f.Title, "NET_ADMIN") {
				found = true
				assert.GreaterOrEqual(t, f.Severity, finding.SeverityHigh)
				break
			}
		}
		assert.True(t, found, "Should detect NET_ADMIN capability")
	})

	t.Run("detects docker socket mount", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.32" {
				found = true
				assert.Equal(t, finding.SeverityCritical, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect Docker socket mount")
	})

	t.Run("detects sensitive path mounts", func(t *testing.T) {
		sensitivePaths := []string{
			"/etc/passwd",
			"/root/.ssh",
			"/proc",
			"/sys",
			"/",
		}
		foundCount := 0
		for _, path := range sensitivePaths {
			for _, f := range findings {
				if containsIgnoreCase(f.Title, path) &&
					f.RuleID == "CIS-5.6" {
					foundCount++
					assert.GreaterOrEqual(t, f.Severity, finding.SeverityHigh,
						"Mount %s should be HIGH or CRITICAL", path)
					break
				}
			}
		}
		assert.GreaterOrEqual(t, foundCount, 3,
			"Should detect multiple sensitive path mounts")
	})

	t.Run("detects host PID mode", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.16" {
				found = true
				assert.Equal(t, finding.SeverityHigh, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect pid: host")
	})

	t.Run("detects host IPC mode", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.17" {
				found = true
				assert.Equal(t, finding.SeverityHigh, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect ipc: host")
	})

	t.Run("detects host network mode", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.10" {
				found = true
				assert.Equal(t, finding.SeverityHigh, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect network_mode: host")
	})

	t.Run("detects missing memory limit", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.11" {
				found = true
				assert.Equal(t, finding.SeverityMedium, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect missing memory limit")
	})

	t.Run("detects missing CPU limit", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.12" {
				found = true
				assert.Equal(t, finding.SeverityMedium, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect missing CPU limit")
	})

	t.Run("detects missing PIDs limit", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.29" {
				found = true
				assert.Equal(t, finding.SeverityMedium, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect missing PIDs limit")
	})

	t.Run("detects no read-only root filesystem", func(t *testing.T) {
		found := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.13" {
				found = true
				assert.Equal(t, finding.SeverityMedium, f.Severity)
				break
			}
		}
		assert.True(t, found, "Should detect writable root filesystem")
	})

	t.Run("has many critical findings", func(t *testing.T) {
		criticalCount := 0
		for _, f := range findings {
			if f.Severity == finding.SeverityCritical {
				criticalCount++
			}
		}
		assert.GreaterOrEqual(t, criticalCount, 5,
			"Should have at least 5 CRITICAL findings")
	})

	t.Run("has high severity findings", func(t *testing.T) {
		highCount := 0
		for _, f := range findings {
			if f.Severity >= finding.SeverityHigh {
				highCount++
			}
		}
		assert.GreaterOrEqual(t, highCount, 10,
			"Should have at least 10 HIGH+ severity findings")
	})
}

func TestContainerAnalyzer_SecureContainer(t *testing.T) {
	container := loadContainerJSON(t, "secure-container.json")

	analyzer := &ContainerAnalyzer{defaultSeccomp: "builtin"}
	findings := analyzer.analyzeContainer(container)

	t.Run("no privileged mode", func(t *testing.T) {
		hasPrivileged := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.5" {
				hasPrivileged = true
			}
		}
		assert.False(t, hasPrivileged, "Should NOT have privileged finding")
	})

	t.Run("no critical capabilities", func(t *testing.T) {
		criticalCapCount := 0
		for _, f := range findings {
			if f.RuleID == "CIS-5.4" &&
				f.Severity == finding.SeverityCritical {
				criticalCapCount++
			}
		}
		assert.Equal(t, 0, criticalCapCount,
			"Should have no CRITICAL capability findings")
	})

	t.Run("no docker socket mount", func(t *testing.T) {
		hasSocket := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.32" {
				hasSocket = true
			}
		}
		assert.False(t, hasSocket, "Should NOT have docker socket mount")
	})

	t.Run("no sensitive path mounts", func(t *testing.T) {
		sensitiveMountCount := 0
		for _, f := range findings {
			if f.RuleID == "CIS-5.6" && f.Severity >= finding.SeverityHigh {
				sensitiveMountCount++
			}
		}
		assert.Equal(t, 0, sensitiveMountCount,
			"Should have no sensitive path mounts")
	})

	t.Run("no host namespace modes", func(t *testing.T) {
		hostNamespaces := []string{"CIS-5.10", "CIS-5.16", "CIS-5.17"}
		for _, ruleID := range hostNamespaces {
			found := false
			for _, f := range findings {
				if f.RuleID == ruleID {
					found = true
				}
			}
			assert.False(t, found, "Should NOT have %s finding", ruleID)
		}
	})

	t.Run("has memory limit", func(t *testing.T) {
		hasNoMemLimit := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.11" {
				hasNoMemLimit = true
			}
		}
		assert.False(t, hasNoMemLimit, "Should have memory limit configured")
	})

	t.Run("has CPU limit", func(t *testing.T) {
		hasNoCPULimit := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.12" {
				hasNoCPULimit = true
			}
		}
		assert.False(t, hasNoCPULimit, "Should have CPU limit configured")
	})

	t.Run("has PIDs limit", func(t *testing.T) {
		hasNoPIDsLimit := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.29" {
				hasNoPIDsLimit = true
			}
		}
		assert.False(t, hasNoPIDsLimit, "Should have PIDs limit configured")
	})

	t.Run("has read-only root filesystem", func(t *testing.T) {
		hasNoReadOnly := false
		for _, f := range findings {
			if f.RuleID == "CIS-5.13" {
				hasNoReadOnly = true
			}
		}
		assert.False(
			t,
			hasNoReadOnly,
			"Should have read-only root filesystem",
		)
	})

	t.Run("no critical findings", func(t *testing.T) {
		assert.False(
			t,
			findings.HasSeverityAtOrAbove(finding.SeverityCritical),
			"Secure container should have no CRITICAL findings",
		)
	})

	t.Run("no other findings", func(t *testing.T) {
		assert.Empty(t, findings, describe(findings))
	})
}

func TestContainerAnalyzer_DefaultContainer(t *testing.T) {
	analyzer := &ContainerAnalyzer{defaultSeccomp: "builtin"}
	findings := analyzer.analyzeContainer(
		loadContainerJSON(t, "default-container.json"),
	)

	t.Run("docker-default profile is not a finding", func(t *testing.T) {
		assert.Empty(t, byRule(findings, "CIS-5.2"), describe(findings))
	})

	t.Run("built-in seccomp profile is not a finding", func(t *testing.T) {
		assert.Empty(t, byRule(findings, "CIS-5.22"), describe(findings))
	})

	t.Run("volume and tmpfs are not host mounts", func(t *testing.T) {
		assert.Empty(t, byRule(findings, "CIS-5.6"), describe(findings))
	})

	t.Run("missing no-new-privileges is a finding", func(t *testing.T) {
		assert.Len(t, byRule(findings, "CIS-5.26"), 1, describe(findings))
	})
}

func TestContainerAnalyzer_UnconfinedContainer(t *testing.T) {
	analyzer := &ContainerAnalyzer{}
	findings := analyzer.analyzeContainer(
		loadContainerJSON(t, "unconfined-container.json"),
	)

	t.Run("disabled AppArmor is high", func(t *testing.T) {
		disabled := byRule(findings, "CIS-5.2")
		require.Len(t, disabled, 1, describe(findings))
		assert.Equal(t, finding.SeverityHigh, disabled[0].Severity)
	})

	t.Run("disabled seccomp is high", func(t *testing.T) {
		disabled := byRule(findings, "CIS-5.22")
		require.Len(t, disabled, 1, describe(findings))
		assert.Equal(t, finding.SeverityHigh, disabled[0].Severity)
	})

	t.Run("all capabilities are critical", func(t *testing.T) {
		added := byRule(findings, "CIS-5.4")
		require.Len(t, added, 1, describe(findings))
		assert.Equal(t, finding.SeverityCritical, added[0].Severity)
	})

	t.Run("no-new-privileges=true is honored", func(t *testing.T) {
		assert.Empty(t, byRule(findings, "CIS-5.26"), describe(findings))
	})

	t.Run("reports more than a default container", func(t *testing.T) {
		defaults := analyzer.analyzeContainer(
			loadContainerJSON(t, "default-container.json"),
		)
		assert.Greater(
			t,
			len(findings.AtOrAbove(finding.SeverityHigh)),
			len(defaults.AtOrAbove(finding.SeverityHigh)),
		)
	})
}

func TestContainerAnalyzer_AppArmor(t *testing.T) {
	testCases := []struct {
		name    string
		profile string
		options []string
		want    int
	}{
		{"default profile", "docker-default", nil, 0},
		{"custom profile", "my-nginx", []string{"apparmor=my-nginx"}, 0},
		{"unconfined", "unconfined", nil, 1},
		{"not started, unconfined", "", []string{"apparmor=unconfined"}, 1},
		{"old separator", "", []string{"apparmor:unconfined"}, 1},
		{"not started, or no AppArmor on the host", "", nil, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctr := loadContainerJSON(t, "secure-container.json")
			ctr.AppArmorProfile = tc.profile
			ctr.HostConfig.SecurityOpt = tc.options

			findings := (&ContainerAnalyzer{}).analyzeContainer(ctr)
			assert.Len(
				t,
				byRule(findings, "CIS-5.2"),
				tc.want,
				describe(findings),
			)
		})
	}
}

func TestContainerAnalyzer_Seccomp(t *testing.T) {
	for option, want := range map[string]map[finding.Severity]int{
		"seccomp=builtin":          {},
		`seccomp={"syscalls": []}`: {},
		"seccomp=unconfined":       {finding.SeverityHigh: 1},
		"seccomp:unconfined":       {finding.SeverityHigh: 1},
		"label=disable":            {finding.SeverityMedium: 1},
	} {
		ctr := loadContainerJSON(t, "secure-container.json")
		ctr.HostConfig.SecurityOpt = []string{option}

		profile := byRule(
			(&ContainerAnalyzer{}).analyzeContainer(ctr),
			"CIS-5.22",
		)
		assert.Equal(t, want, profile.CountBySeverity(), option)
		for _, f := range profile {
			assert.Contains(t, f.Remediation, "seccomp=builtin", option)
		}
	}
}

func TestContainerAnalyzer_NoNewPrivileges(t *testing.T) {
	restricted := []string{
		"no-new-privileges",
		"no-new-privileges=true",
		"no-new-privileges:true",
		"no-new-privileges=1",
	}
	unrestricted := []string{
		"no-new-privileges=false",
		"no-new-privileges:false",
		"no-new-privileges=0",
		"label=disable",
	}

	count := func(t *testing.T, option string) int {
		ctr := loadContainerJSON(t, "secure-container.json")
		ctr.HostConfig.SecurityOpt = []string{option}
		return len(byRule(
			(&ContainerAnalyzer{}).analyzeContainer(ctr),
			"CIS-5.26",
		))
	}

	for _, option := range restricted {
		assert.Equal(t, 0, count(t, option), option)
	}
	for _, option := range unrestricted {
		assert.Equal(t, 1, count(t, option), option)
	}
}

func TestContainerAnalyzer_DaemonWideNoNewPrivileges(t *testing.T) {
	restrictByDefault := func() {
		daemon.ChangeInfo(func(info *system.Info) {
			info.SecurityOptions = append(
				info.SecurityOptions,
				"name=no-new-privileges",
			)
		})
	}

	testCases := []struct {
		name    string
		prepare func()
		options []string
		want    int
	}{
		{"daemon default", restrictByDefault, nil, 0},
		{
			"container opts out",
			restrictByDefault,
			[]string{"no-new-privileges=false"},
			1,
		},
		{"no daemon default", func() {}, nil, 1},
		{"info is not available", daemon.BlockInfo, nil, 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctr := loadContainerJSON(t, "secure-container.json")
			ctr.HostConfig.SecurityOpt = tc.options
			daemon.Reset()
			daemon.AddContainer(ctr)
			tc.prepare()

			client, err := docker.NewClient()
			require.NoError(t, err)
			findings, err := NewContainerAnalyzer(client, config.New()).
				Analyze(t.Context())
			require.NoError(t, err)
			assert.Len(
				t,
				byRule(findings, "CIS-5.26"),
				tc.want,
				describe(findings),
			)
		})
	}
}

func TestContainerAnalyzer_DaemonWideSeccomp(t *testing.T) {
	withDefault := func(profile string) func() {
		return func() {
			daemon.ChangeInfo(withSecurityOptions(
				"name=apparmor",
				"name=seccomp,profile="+profile,
			))
		}
	}
	withoutSeccomp := func() { daemon.ChangeInfo(withSecurityOptions()) }

	testCases := []struct {
		name       string
		prepare    func()
		options    []string
		privileged bool
		want       map[finding.Severity]int
	}{
		{"built-in default", withDefault("builtin"), nil, false, nil},
		{"custom default", withDefault("/etc/seccomp.json"), nil, false, nil},
		{
			"unconfined default", withDefault("unconfined"), nil, false,
			map[finding.Severity]int{finding.SeverityHigh: 1},
		},
		{
			"unconfined default, own profile", withDefault("unconfined"),
			[]string{"seccomp=builtin"},
			false, nil,
		},
		{
			"unconfined default, privileged", withDefault("unconfined"),
			nil, true, nil,
		},
		{
			"built-in default, switched off", withDefault("builtin"),
			[]string{"seccomp=unconfined"},
			false,
			map[finding.Severity]int{finding.SeverityHigh: 1},
		},
		{
			"daemon without seccomp", withoutSeccomp, nil, false,
			map[finding.Severity]int{finding.SeverityMedium: 1},
		},
		{
			"info is not available", daemon.BlockInfo, nil, false,
			map[finding.Severity]int{finding.SeverityMedium: 1},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctr := loadContainerJSON(t, "secure-container.json")
			ctr.HostConfig.SecurityOpt = tc.options
			ctr.HostConfig.Privileged = tc.privileged
			daemon.Reset()
			daemon.AddContainer(ctr)
			tc.prepare()

			client, err := docker.NewClient()
			require.NoError(t, err)
			findings, err := NewContainerAnalyzer(client, config.New()).
				Analyze(t.Context())
			require.NoError(t, err)

			seccomp := byRule(findings, "CIS-5.22")
			assert.Len(t, seccomp, len(tc.want), describe(findings))
			for severity, count := range tc.want {
				assert.Len(t, seccomp.BySeverity(severity), count)
			}
			for _, f := range seccomp {
				assert.Contains(t, f.Remediation, "seccomp=builtin")
			}
		})
	}
}

func TestContainerAnalyzer_AllCapabilities(t *testing.T) {
	for _, spelling := range []string{"ALL", "all", "CAP_ALL"} {
		ctr := loadContainerJSON(t, "secure-container.json")
		ctr.HostConfig.CapAdd = []string{spelling}

		findings := (&ContainerAnalyzer{}).analyzeContainer(ctr)
		added := byRule(findings, "CIS-5.4")
		if assert.Len(t, added, 1, "%s: %s", spelling, describe(findings)) {
			assert.Equal(t, finding.SeverityCritical, added[0].Severity)
		}
	}
}

func TestContainerAnalyzer_RuntimeSockets(t *testing.T) {
	sockets := []string{
		"/var/run/docker.sock",
		"/run/user/1001/docker.sock",
		"/run/docker/plugins/example.sock",
	}

	ctr := loadContainerJSON(t, "secure-container.json")
	ctr.Mounts = nil
	for _, socket := range sockets {
		ctr.Mounts = append(ctr.Mounts, container.MountPoint{
			Type: mount.TypeBind, Source: socket, Destination: socket,
		})
	}

	mounted := byRule(
		(&ContainerAnalyzer{}).analyzeContainer(ctr),
		"CIS-5.32",
	)
	require.Len(t, mounted, len(sockets), describe(mounted))
	for i, socket := range sockets {
		assert.Contains(t, mounted[i].Title, socket)
		assert.NotEmpty(t, mounted[i].Description, socket)
	}
}

func TestContainerAnalyzer_Limits(t *testing.T) {
	pids := func(limit int64) *int64 { return &limit }

	testCases := []struct {
		name      string
		resources container.Resources
		want      []string
	}{
		{"nothing set", container.Resources{}, []string{
			"CIS-5.11", "CIS-5.12", "CIS-5.29",
		}},
		{"set to unlimited", container.Resources{
			CPUQuota:  -1,
			PidsLimit: pids(-1),
		}, []string{"CIS-5.11", "CIS-5.12", "CIS-5.29"}},
		{"a CPU period alone limits nothing", container.Resources{
			Memory:    1 << 30,
			CPUPeriod: 100000,
			PidsLimit: pids(100),
		}, []string{"CIS-5.12"}},
		{"CPU quota", container.Resources{
			Memory:    1 << 30,
			CPUQuota:  50000,
			PidsLimit: pids(100),
		}, nil},
		{"CPU shares", container.Resources{
			Memory:    1 << 30,
			CPUShares: 512,
			PidsLimit: pids(100),
		}, nil},
		{"CPUs", container.Resources{
			Memory:    1 << 30,
			NanoCPUs:  1e9,
			PidsLimit: pids(100),
		}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctr := loadContainerJSON(t, "secure-container.json")
			ctr.HostConfig.Resources = tc.resources

			findings := (&ContainerAnalyzer{}).analyzeContainer(ctr)
			var missing []string
			for _, f := range findings {
				switch f.RuleID {
				case "CIS-5.11", "CIS-5.12", "CIS-5.29":
					missing = append(missing, f.RuleID)
				}
			}
			assert.Equal(t, tc.want, missing, describe(findings))
		})
	}
}

func TestContainerAnalyzer_OnlyBindMountsExposeTheHost(t *testing.T) {
	const dataRoot = "/var/lib/docker/volumes"

	testCases := []struct {
		kind   mount.Type
		source string
		want   int
	}{
		{mount.TypeBind, dataRoot, 1},
		{mount.TypeVolume, dataRoot + "/web/_data", 0},
		{mount.TypeTmpfs, "", 0},
	}

	for _, tc := range testCases {
		ctr := loadContainerJSON(t, "secure-container.json")
		ctr.Mounts = []container.MountPoint{
			{Type: tc.kind, Source: tc.source, Destination: "/data"},
		}

		findings := (&ContainerAnalyzer{}).analyzeContainer(ctr)
		assert.Len(
			t,
			byRule(findings, "CIS-5.6"),
			tc.want,
			"%s: %s",
			tc.kind,
			describe(findings),
		)
	}
}

func TestContainerAnalyzer_TargetInfo(t *testing.T) {
	container := loadContainerJSON(t, "privileged-container.json")

	analyzer := &ContainerAnalyzer{}
	findings := analyzer.analyzeContainer(container)

	require.NotEmpty(t, findings, "Should have findings")

	t.Run("target has correct type", func(t *testing.T) {
		for _, f := range findings {
			assert.Equal(t, finding.TargetContainer, f.Target.Type)
		}
	})

	t.Run("target has container name", func(t *testing.T) {
		for _, f := range findings {
			assert.Equal(t, "dangerous-container", f.Target.Name)
			break
		}
	})

	t.Run("target has container ID", func(t *testing.T) {
		for _, f := range findings {
			assert.NotEmpty(t, f.Target.ID)
			assert.Equal(
				t,
				"abc123def456789012345678901234567890123456789012345678901234567890",
				f.Target.ID,
			)
			break
		}
	})
}

func TestContainerAnalyzer_CategoryAndRemediation(t *testing.T) {
	container := loadContainerJSON(t, "privileged-container.json")

	analyzer := &ContainerAnalyzer{}
	findings := analyzer.analyzeContainer(container)

	require.NotEmpty(t, findings, "Should have findings")

	t.Run("findings have category", func(t *testing.T) {
		for _, f := range findings {
			assert.Equal(t, string(CategoryContainerRuntime), f.Category)
		}
	})

	t.Run("findings have remediation", func(t *testing.T) {
		for _, f := range findings {
			assert.NotEmpty(t, f.Remediation,
				"Finding %s should have remediation", f.RuleID)
		}
	})

	t.Run("CIS findings have control info", func(t *testing.T) {
		for _, f := range findings {
			if len(f.RuleID) >= 4 && f.RuleID[:4] == "CIS-" {
				assert.NotNil(t, f.CISControl,
					"CIS finding %s should have CISControl", f.RuleID)
			}
		}
	})
}

func TestContainerAnalyzer_Comparison(t *testing.T) {
	privileged := loadContainerJSON(t, "privileged-container.json")
	secure := loadContainerJSON(t, "secure-container.json")

	analyzer := &ContainerAnalyzer{}

	privilegedFindings := analyzer.analyzeContainer(privileged)
	secureFindings := analyzer.analyzeContainer(secure)

	t.Run("privileged has more findings than secure", func(t *testing.T) {
		assert.Greater(t, len(privilegedFindings), len(secureFindings),
			"Privileged container should have more findings")
	})

	t.Run(
		"privileged has critical findings, secure does not",
		func(t *testing.T) {
			assert.True(
				t,
				privilegedFindings.HasSeverityAtOrAbove(
					finding.SeverityCritical,
				),
				"Privileged should have CRITICAL findings",
			)
			assert.False(
				t,
				secureFindings.HasSeverityAtOrAbove(finding.SeverityCritical),
				"Secure should NOT have CRITICAL findings",
			)
		},
	)

	t.Run("severity distribution differs", func(t *testing.T) {
		privCritical := privilegedFindings.BySeverity(
			finding.SeverityCritical,
		)
		secureCritical := secureFindings.BySeverity(finding.SeverityCritical)

		assert.Greater(t, len(privCritical), len(secureCritical),
			"Privileged should have more CRITICAL findings")
	})
}

func containsIgnoreCase(s, substr string) bool {
	s = toLower(s)
	substr = toLower(substr)
	return contains(s, substr)
}

func toLower(s string) string {
	result := make([]rune, len(s))
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			result[i] = r + 32
		} else {
			result[i] = r
		}
	}
	return string(result)
}

func contains(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
