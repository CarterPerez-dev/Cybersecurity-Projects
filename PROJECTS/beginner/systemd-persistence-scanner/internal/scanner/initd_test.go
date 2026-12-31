/*
©AngelaMos | 2026
initd_test.go

Tests for the scanner of init scripts and rc.local

World-writable scripts are tested in scanner_test.go.

Tests:
  Any command in rc.local is a finding, and so is each suspicious line
  An rc.local with only comments and exit 0 gives none
  A download in an init script is found, unless it is commented out

Connects to:
  initd.go - the code under test
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import "testing"

func TestInitdScanner_RcLocal(t *testing.T) {
	assertFixture(
		t, &InitdScanner{}, rcLocalPath, "initd/rc.local",
		"MEDIUM rc.local contains executable content",
		"MEDIUM temporary directory reference",
		"HIGH download-and-execute chain",
	)
}

func TestInitdScanner_EmptyRcLocal(t *testing.T) {
	tree := t.TempDir()
	plantFile(
		t, tree, rcLocalPath, "#!/bin/sh\n# nothing here\nexit 0\n",
	)

	assertTitles(t, scanTree(t, &InitdScanner{}, tree))
}

func TestInitdScanner_InitScript(t *testing.T) {
	tree := t.TempDir()
	plantFile(
		t, tree, "/etc/init.d/updater",
		"#!/bin/sh\n# "+downloadExec+"\n"+downloadExec+"\n",
	)

	assertTitles(
		t, scanTree(t, &InitdScanner{}, tree),
		"HIGH download-and-execute chain",
	)
}
