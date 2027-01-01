/*
©AngelaMos | 2026
atjob_test.go

Tests for the at job scanner

Tests:
  A pending job is a finding, and so is the download in its script
  Every spool directory is read, without its counter file and its folders
  A spool without a job gives no finding

Connects to:
  atjob.go - the code under test
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import "testing"

func TestAtJobScanner_PendingJob(t *testing.T) {
	assertFixture(
		t, &AtJobScanner{}, "/var/spool/at/a0001501c2b3c4",
		"atjob/pending-job",
		"LOW Pending at job found",
		"HIGH download-and-execute chain",
	)
}

func TestAtJobScanner_EverySpool(t *testing.T) {
	for _, spool := range []string{
		"/var/spool/cron/atjobs",
		"/var/spool/at",
		"/var/spool/atjobs",
		"/var/spool/atd",
		"/var/spool/at/atjobs",
	} {
		t.Run(spool, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, spool+"/.SEQ", "00001\n")
			plantFile(t, tree, spool+"/spool/a00015", "job output\n")
			plantFile(t, tree, spool+"/a0001501c2b3c4", "true\n")

			assertTitles(
				t, scanTree(t, &AtJobScanner{}, tree),
				"LOW Pending at job found",
			)
		})
	}
}

func TestAtJobScanner_NoPendingJob(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/var/spool/at/.SEQ", "00001\n")

	assertTitles(t, scanTree(t, &AtJobScanner{}, tree))
}
