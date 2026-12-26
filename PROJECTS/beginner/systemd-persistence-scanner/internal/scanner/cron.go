/*
©AngelaMos | 2026
cron.go

Scans all cron locations for persistence indicators

Checks per-user crontabs, system crontab, cron.d drop-ins, periodic
cron directories, and anacron. Each kind of file puts a different
number of fields in front of the command: a system crontab has a user
column that a per-user crontab lacks, an anacrontab has a period, a
delay and a job name, and the periodic directories hold plain scripts.
Runs the commands, and any environment settings around them, through
the suspicious pattern engine, and flags files that any user can edit.

MITRE ATT&CK:
  T1053.003 - Scheduled Task/Job: Cron
*/

package scanner

import (
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	cronScannerName = "cron"
	mitreCron       = "T1053.003"
	cronTitle       = "Suspicious cron entry: "
)

const (
	nicknameFields      = 1
	anacrontabFields    = 3
	userCrontabFields   = 5
	systemCrontabFields = 6
)

var cronScriptDirs = []string{
	"/etc/cron.hourly",
	"/etc/cron.daily",
	"/etc/cron.weekly",
	"/etc/cron.monthly",
	"/etc/cron.yearly",
}

var cronSpoolDirs = []string{
	"/var/spool/cron/crontabs",
	"/var/spool/cron/tabs",
	"/var/spool/cron",
}

var cronAssignment = regexp.MustCompile(`^\s*[^\s=]+\s*=`)

func init() {
	Register(&CronScanner{})
}

type CronScanner struct{}

func (c *CronScanner) Name() string {
	return cronScannerName
}

func (c *CronScanner) Scan(
	root *Root,
) []types.Finding {
	findings := c.scanCrontab(
		root, "/etc/crontab", systemCrontabFields,
	)
	findings = append(
		findings,
		c.scanCrontab(
			root, "/etc/anacrontab", anacrontabFields,
		)...,
	)

	findings = append(
		findings,
		c.scanDir(root, "/etc/cron.d", systemCrontabFields)...,
	)
	for _, dir := range cronScriptDirs {
		findings = append(findings, c.scanScripts(root, dir)...)
	}
	for _, dir := range cronSpoolDirs {
		findings = append(
			findings,
			c.scanDir(root, dir, userCrontabFields)...,
		)
	}

	return findings
}

func (c *CronScanner) scanDir(
	root *Root, dir string, leading int,
) []types.Finding {
	var findings []types.Finding
	for _, path := range root.ListFiles(dir) {
		findings = append(
			findings,
			c.scanCrontab(root, path, leading)...,
		)
	}
	return findings
}

func (c *CronScanner) scanScripts(
	root *Root, dir string,
) []types.Finding {
	var findings []types.Finding
	for _, path := range root.ListFiles(dir) {
		for _, f := range ScanFileForPatterns(
			root, path, cronScannerName, mitreCron,
		) {
			f.Title = cronTitle + f.Title
			findings = append(findings, f)
		}
		findings = append(
			findings, c.checkPermissions(root, path)...,
		)
	}
	return findings
}

func (c *CronScanner) scanCrontab(
	root *Root, path string, leading int,
) []types.Finding {
	lines := root.ReadLines(path)
	if leading == anacrontabFields {
		lines = joinContinuations(lines, " ")
	}

	var findings []types.Finding
	for _, line := range lines {
		if IsCommentOrEmpty(line) {
			continue
		}

		cmd := extractCronCommand(line, leading)
		if cmd == "" {
			cmd = line
		}

		matched, sev, label := MatchLine(cmd)
		if matched {
			findings = append(findings, types.Finding{
				Scanner:  cronScannerName,
				Severity: sev,
				Title:    cronTitle + label,
				Path:     path,
				Evidence: strings.TrimSpace(line),
				MITRE:    mitreCron,
			})
		}
	}
	return append(findings, c.checkPermissions(root, path)...)
}

func (c *CronScanner) checkPermissions(
	root *Root, path string,
) []types.Finding {
	if !root.IsWorldWritable(path) {
		return nil
	}

	return []types.Finding{{
		Scanner:  cronScannerName,
		Severity: types.SeverityMedium,
		Title:    "World-writable cron file",
		Path:     path,
		Evidence: "Any user can modify this cron entry",
		MITRE:    mitreCron,
	}}
}

func extractCronCommand(line string, leading int) string {
	if IsCommentOrEmpty(line) || cronAssignment.MatchString(line) {
		return ""
	}

	fields := strings.Fields(line)
	if strings.HasPrefix(fields[0], "@") {
		leading = nicknameFields
	}
	if len(fields) <= leading {
		return strings.TrimSpace(line)
	}
	return strings.Join(fields[leading:], " ")
}
