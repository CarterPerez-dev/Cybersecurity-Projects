/*
©AngelaMos | 2026
capabilities_test.go

Tests: how dangerous each Linux capability is

Tests:
  TestCapabilities - every capability of the kernel, and ALL, with its rating
  TestGetCapabilityInfo_Spellings - the names Docker accepts
  TestGetCapabilityInfo_UnknownNames - nothing that only looks like one

Connects to:
  capabilities.go - under test
  paths_test.go - ratings
*/

package rules

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func TestCapabilities(t *testing.T) {
	want := ratings(map[finding.Severity]string{
		finding.SeverityCritical: `
			CAP_ALL CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO
			CAP_SYS_PTRACE CAP_BPF CAP_MAC_ADMIN CAP_MAC_OVERRIDE`,

		finding.SeverityHigh: `
			CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SETFCAP
			CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_MKNOD
			CAP_NET_ADMIN CAP_SYS_BOOT CAP_AUDIT_CONTROL
			CAP_CHECKPOINT_RESTORE`,

		finding.SeverityMedium: `
			CAP_CHOWN CAP_FSETID CAP_KILL CAP_LINUX_IMMUTABLE
			CAP_NET_RAW CAP_IPC_OWNER CAP_SYS_CHROOT CAP_SYS_NICE
			CAP_SYS_RESOURCE CAP_SYS_TIME CAP_SYSLOG CAP_AUDIT_WRITE
			CAP_AUDIT_READ CAP_PERFMON`,

		finding.SeverityLow: `
			CAP_NET_BIND_SERVICE CAP_NET_BROADCAST CAP_IPC_LOCK
			CAP_SYS_PACCT CAP_SYS_TTY_CONFIG CAP_LEASE CAP_WAKE_ALARM
			CAP_BLOCK_SUSPEND`,
	})

	listed := map[string]finding.Severity{}
	for name, info := range Capabilities {
		listed[name] = info.Severity
		assert.NotEmpty(t, info.Description, name)
	}
	assert.Equal(t, want, listed)
}

func TestGetCapabilityInfo_Spellings(t *testing.T) {
	for _, name := range []string{
		"CAP_NET_RAW", "NET_RAW", "cap_net_raw", "net_raw", " Net_Raw ",
	} {
		info, isKnown := GetCapabilityInfo(name)
		assert.True(t, isKnown, "%q", name)
		assert.Equal(t, Capabilities["CAP_NET_RAW"], info, "%q", name)
	}
}

func TestGetCapabilityInfo_UnknownNames(t *testing.T) {
	for _, name := range []string{"", "CAP_", "NET_RAWS", "RAW", "NONE"} {
		_, isKnown := GetCapabilityInfo(name)
		assert.False(t, isKnown, "%q", name)
	}
}
