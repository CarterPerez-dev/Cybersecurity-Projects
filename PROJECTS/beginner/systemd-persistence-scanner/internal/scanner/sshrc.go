/*
©AngelaMos | 2026
sshrc.go

Scans /etc/ssh/sshrc for system-wide SSH login persistence

The sshrc file executes as the connecting user on every SSH login,
unless that user has a ~/.ssh/rc, which runs instead. Attackers plant
callbacks here because it runs before the user's shell and is rarely
audited.

MITRE ATT&CK:
  T1546.004 - Event Triggered Execution: Unix Shell Configuration Modification
*/

package scanner

import (
	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	sshrcScannerName = "sshrc"
	mitreSSHRC       = "T1546.004"
	sshrcPath        = "/etc/ssh/sshrc"
)

func init() {
	Register(&SSHRCScanner{})
}

type SSHRCScanner struct{}

func (s *SSHRCScanner) Name() string {
	return sshrcScannerName
}

func (s *SSHRCScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	if !root.FileExists(sshrcPath) {
		return nil
	}

	findings = append(findings, types.Finding{
		Scanner:  sshrcScannerName,
		Severity: types.SeverityMedium,
		Title:    "System-wide sshrc login script exists",
		Path:     sshrcPath,
		Evidence: withChecksum(
			root, sshrcPath, sshrcPath+" runs on every SSH login",
		),
		MITRE: mitreSSHRC,
	})

	findings = append(
		findings,
		ScanFileForPatterns(
			root, sshrcPath, sshrcScannerName, mitreSSHRC,
		)...,
	)

	if root.IsWorldWritable(sshrcPath) {
		findings = append(findings, types.Finding{
			Scanner:  sshrcScannerName,
			Severity: types.SeverityMedium,
			Title:    "World-writable sshrc script",
			Path:     sshrcPath,
			Evidence: "Any user can modify this login script",
			MITRE:    mitreSSHRC,
		})
	}

	return findings
}
