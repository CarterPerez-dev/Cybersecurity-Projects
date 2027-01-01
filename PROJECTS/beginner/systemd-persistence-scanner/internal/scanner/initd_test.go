/*
©AngelaMos | 2026
initd_test.go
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
