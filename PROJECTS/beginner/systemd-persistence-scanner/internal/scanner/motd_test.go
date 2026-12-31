/*
©AngelaMos | 2026
motd_test.go

Tests for the MOTD script scanner

World-writable scripts are tested in scanner_test.go.

Tests:
  A script that greets and prints the load gives no finding
  A program in /tmp and a download piped into bash are found

Connects to:
  motd.go - the code under test
  helpers_test.go - assertFixture() plants the scripts from testdata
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
