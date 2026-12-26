/*
©AngelaMos | 2026
sshrc_test.go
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
