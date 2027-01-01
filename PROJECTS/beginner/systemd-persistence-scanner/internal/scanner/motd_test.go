/*
©AngelaMos | 2026
motd_test.go
*/

package scanner

import "testing"

func TestMOTDScanner_CleanScript(t *testing.T) {
	assertFixture(
		t, &MOTDScanner{}, "/etc/update-motd.d/00-header",
		"motd/clean-motd",
	)
}

func TestMOTDScanner_SuspiciousScript(t *testing.T) {
	assertFixture(
		t, &MOTDScanner{}, "/etc/update-motd.d/99-status",
		"motd/suspicious-motd",
		"MEDIUM temporary directory reference",
		"HIGH download-and-execute chain",
	)
}
