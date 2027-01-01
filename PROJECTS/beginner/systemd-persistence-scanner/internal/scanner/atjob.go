/*
©AngelaMos | 2026
atjob.go

Scans the at job spool for scheduled one-time persistence

Checks the spool directories for pending at jobs that execute commands at
a scheduled time, leaving out the counter file that at keeps next to
them. At jobs are frequently overlooked during incident response.

The spool is set when at is compiled, so distributions differ. The list
has the directories of Debian, Red Hat, and SUSE, the one that Arch,
Alpine, and Void share, and the one of Gentoo.

MITRE ATT&CK:
  T1053.002 - Scheduled Task/Job: At
*/

package scanner

import (
	"path/filepath"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	atjobScannerName = "atjob"
	mitreAt          = "T1053.002"
	atCounterFile    = ".SEQ"
)

var atDirs = []string{
	"/var/spool/cron/atjobs",
	"/var/spool/at",
	"/var/spool/atjobs",
	"/var/spool/atd",
	"/var/spool/at/atjobs",
}

func init() {
	Register(&AtJobScanner{})
}

type AtJobScanner struct{}

func (a *AtJobScanner) Name() string {
	return atjobScannerName
}

func (a *AtJobScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, dir := range atDirs {
		for _, path := range root.ListFiles(dir) {
			if filepath.Base(path) == atCounterFile {
				continue
			}

			findings = append(findings, types.Finding{
				Scanner:  atjobScannerName,
				Severity: types.SeverityLow,
				Title:    "Pending at job found",
				Path:     path,
				Evidence: withChecksum(
					root, path, "Scheduled one-time execution",
				),
				MITRE: mitreAt,
			})

			findings = append(
				findings,
				ScanFileForPatterns(
					root, path, atjobScannerName, mitreAt,
				)...,
			)
		}
	}

	return findings
}
