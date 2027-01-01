/*
©AngelaMos | 2026
sshrc_test.go

Tests for the scanner of /etc/ssh/sshrc

A world-writable sshrc is tested in scanner_test.go.

Tests:
  The script is a finding by itself, and so is a network tool in it
  A system without the script gives no finding

Connects to:
  sshrc.go - the code under test
  helpers_test.go - plants the script and compares the findings
*/

package scanner

import "testing"

func TestSSHRCScanner_Exists(t *testing.T) {
	const exists = "MEDIUM System-wide sshrc login script exists"

	assertFixture(
		t, &SSHRCScanner{}, sshrcPath, "sshrc/sshrc-clean", exists,
	)
	assertFixture(
		t, &SSHRCScanner{}, sshrcPath, "sshrc/sshrc-malicious",
		exists, "MEDIUM network tool invocation",
	)
}

func TestSSHRCScanner_Missing(t *testing.T) {
	assertTitles(t, scanTree(t, &SSHRCScanner{}, t.TempDir()))
}
