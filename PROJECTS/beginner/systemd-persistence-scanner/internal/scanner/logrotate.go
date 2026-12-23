/*
©AngelaMos | 2026
logrotate.go

Scans logrotate configuration for persistence via rotate hooks

Parses /etc/logrotate.d/ configs for the script blocks that execute
shell commands as root during log rotation: postrotate, prerotate,
firstaction, lastaction, and preremove. Attackers embed callbacks here
because these files are rarely audited.

A block does not have to start on a line of its own. logrotate accepts
the keyword behind an opening brace or another option, and what follows
it on the same line belongs to the script. The block ends at a line that
begins with endscript, even when the line before asks to be continued.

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
	logrotateScannerName = "logrotate"
	mitreLogrotate       = "T1053.003"
)

var (
	rotateHook = regexp.MustCompile(
		`^(?:(?:[^#]|\S#)*[\s{])?` +
			`(postrotate|prerotate|firstaction|lastaction|preremove)` +
			`(?:[\s=](.*))?$`,
	)
	rotateEnd = regexp.MustCompile(`^\s*endscript(?:[^A-Za-z]|$)`)
)

type rotateScript struct {
	hook  string
	lines []string
}

func init() {
	Register(&LogrotateScanner{})
}

type LogrotateScanner struct{}

func (l *LogrotateScanner) Name() string {
	return logrotateScannerName
}

func (l *LogrotateScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, path := range root.ListFiles("/etc/logrotate.d") {
		findings = append(
			findings,
			l.scanConfig(root, path)...,
		)
	}

	findings = append(
		findings,
		l.scanConfig(root, "/etc/logrotate.conf")...,
	)

	return findings
}

func (l *LogrotateScanner) scanConfig(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, script := range rotateScripts(root.ReadLines(path)) {
		for _, match := range matchShell(script.lines, script.judge) {
			findings = append(findings, types.Finding{
				Scanner:  logrotateScannerName,
				Severity: match.severity,
				Title:    match.label,
				Path:     path,
				Evidence: strings.TrimSpace(match.text),
				MITRE:    mitreLogrotate,
			})
		}
	}
	return findings
}

func (s rotateScript) judge(
	line string,
) (matched bool, sev types.Severity, title string) {
	matched, sev, label := MatchLine(line)
	if matched {
		return true, sev,
			"Suspicious logrotate " + s.hook + ": " + label
	}
	return containsShellCommand(line), types.SeverityMedium,
		"Logrotate " + s.hook + " runs shell command"
}

func rotateScripts(config []string) []rotateScript {
	var scripts []rotateScript
	open := false
	for _, line := range config {
		if !open {
			start := rotateHook.FindStringSubmatch(line)
			if start != nil {
				open = true
				scripts = append(scripts, rotateScript{
					hook: start[1], lines: []string{start[2]},
				})
			}
			continue
		}

		open = !rotateEnd.MatchString(line)
		if open {
			script := &scripts[len(scripts)-1]
			script.lines = append(script.lines, line)
		}
	}
	return scripts
}
