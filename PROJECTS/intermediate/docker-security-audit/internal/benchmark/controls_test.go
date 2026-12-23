/*
©AngelaMos | 2026
controls_test.go

Tests: the control registry against the published CIS Docker Benchmark
v1.6.0 list

A wrong number sends the reader of a compliance report to the wrong
control, so the numbers, levels, and scoring are compared with the
published list instead of with the registry itself.

Tests:
  TestControls_NumbersMatchCISv160 - each number names its v1.6.0 control
  TestControls_SectionSizesMatchCISv160 - no control missing or invented
  TestControls_LevelsMatchCISv160 - exactly the Level 2 controls are Level 2
  TestControls_ScoringMatchesCISv160 - exactly the manual controls are not
scored
  TestControls_AreComplete - every control has text, a fix, and a reference

Connects to:
  controls.go - registry under test
*/

package benchmark

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var titlesByNumber = map[string]string{
	"2.1":  "Docker daemon as a non-root user",
	"2.2":  "network traffic is restricted between containers",
	"2.3":  "logging level is set to 'info'",
	"2.4":  "allowed to make changes to iptables",
	"2.5":  "insecure registries are not used",
	"2.6":  "aufs storage driver is not used",
	"2.7":  "TLS authentication for Docker daemon",
	"2.8":  "default ulimit is configured appropriately",
	"2.9":  "Enable user namespace support",
	"2.10": "default cgroup usage has been confirmed",
	"2.11": "base device size is not changed",
	"2.12": "authorization for Docker client commands",
	"2.13": "centralized and remote logging",
	"2.14": "restricted from acquiring new privileges",
	"2.15": "live restore is enabled",
	"2.16": "Userland Proxy is Disabled",
	"2.17": "daemon-wide custom seccomp profile",
	"2.18": "experimental features are not implemented",

	"3.21": "/etc/sysconfig/docker file permissions",
	"3.22": "/etc/sysconfig/docker file ownership",

	"4.1":  "user for the container has been created",
	"4.6":  "HEALTHCHECK instructions have been added",
	"4.9":  "COPY is used instead of ADD",
	"4.10": "secrets are not stored in Dockerfiles",
	"4.12": "all signed artifacts are validated",

	"5.1":  "swarm mode is not Enabled",
	"5.2":  "an AppArmor Profile is enabled",
	"5.3":  "SELinux security options are set",
	"5.4":  "Linux kernel capabilities are restricted",
	"5.5":  "privileged containers are not used",
	"5.6":  "sensitive host system directories are not mounted",
	"5.7":  "sshd is not run within containers",
	"5.8":  "privileged ports are not mapped",
	"5.9":  "only needed ports are open",
	"5.10": "host's network namespace is not shared",
	"5.11": "memory usage for containers is limited",
	"5.12": "CPU priority is set appropriately",
	"5.13": "root filesystem is mounted as read only",
	"5.14": "bound to a specific host interface",
	"5.15": "'on-failure' container restart policy",
	"5.16": "host's process namespace is not shared",
	"5.17": "host's IPC namespace is not shared",
	"5.18": "host devices are not directly exposed",
	"5.19": "default ulimit is overwritten at runtime",
	"5.20": "mount propagation mode is not set to shared",
	"5.21": "host's UTS namespace is not shared",
	"5.22": "default seccomp profile is not Disabled",
	"5.23": "exec commands are not used with the privileged option",
	"5.24": "exec commands are not used with the user=root option",
	"5.25": "cgroup usage is confirmed",
	"5.26": "restricted from acquiring additional privileges",
	"5.27": "container health is checked at runtime",
	"5.28": "latest version of their image",
	"5.29": "PIDs cgroup limit is used",
	"5.30": "default bridge 'docker0' is not used",
	"5.31": "host's user namespaces are not shared",
	"5.32": "Docker socket is not mounted inside any containers",

	"7.1": "minimum number of manager nodes",
	"7.2": "swarm services are bound to a specific host interface",
	"7.3": "swarm overlay networks are encrypted",
	"7.4": "secret management commands are used",
	"7.5": "swarm manager is run in auto-lock mode",
	"7.6": "auto-lock key is rotated periodically",
	"7.7": "node certificates are rotated",
	"7.8": "CA certificates are rotated",
	"7.9": "management plane traffic is separated",
}

var controlsPerSection = map[string]int{
	"1": 20, "2": 18, "3": 24, "4": 12, "5": 32, "6": 2, "7": 9,
}

var levelTwoControls = []string{
	"1.1.7", "1.1.8", "1.1.9", "1.1.10", "1.1.11", "1.1.12", "1.1.13",
	"1.1.14", "1.1.15", "1.1.16", "1.1.17", "1.1.18",
	"2.9", "2.10", "2.11", "2.12", "2.13", "2.17",
	"3.17", "3.18", "3.19", "3.20", "3.21", "3.22",
	"4.5", "4.8", "4.11",
	"5.3", "5.23", "5.24", "5.30",
}

var manualControls = []string{
	"1.2.1", "1.2.2",
	"2.1", "2.8", "2.17",
	"4.2", "4.3", "4.4", "4.7", "4.8", "4.9", "4.10", "4.11", "4.12",
	"5.9", "5.18", "5.19", "5.24", "5.28", "5.30",
	"6.1", "6.2",
	"7.4", "7.6", "7.7", "7.8", "7.9",
}

func TestControls_NumbersMatchCISv160(t *testing.T) {
	for number, title := range titlesByNumber {
		control, found := Get(number)
		if assert.True(t, found, "control %s is missing", number) {
			assert.Contains(t, control.Title, title, "control %s", number)
		}
	}
}

func TestControls_SectionSizesMatchCISv160(t *testing.T) {
	sizes := make(map[string]int)
	for _, control := range All() {
		section, _, _ := strings.Cut(control.ID, ".")
		sizes[section]++
	}
	assert.Equal(t, controlsPerSection, sizes)
}

func TestControls_LevelsMatchCISv160(t *testing.T) {
	for _, control := range All() {
		want := 1
		if slices.Contains(levelTwoControls, control.ID) {
			want = 2
		}
		assert.Equal(t, want, control.Level, "level of %s", control.ID)
	}
}

func TestControls_ScoringMatchesCISv160(t *testing.T) {
	for _, control := range All() {
		assert.Equal(
			t,
			!slices.Contains(manualControls, control.ID),
			control.Scored,
			"scoring of %s",
			control.ID,
		)
	}
}

func TestControls_AreComplete(t *testing.T) {
	controls := All()
	require.NotEmpty(t, controls)

	for _, control := range controls {
		assert.NotEmpty(t, control.Section, control.ID)
		assert.NotEmpty(t, control.Description, control.ID)
		assert.NotEmpty(t, control.Remediation, control.ID)
		assert.NotEmpty(t, control.References, control.ID)
	}
}
