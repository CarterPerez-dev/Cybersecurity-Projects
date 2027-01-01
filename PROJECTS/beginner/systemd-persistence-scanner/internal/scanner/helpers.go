/*
©AngelaMos | 2026
helpers.go

Shared line handling used by all scanner modules

Runs the lines of a file through the pattern engine, recognizes
comments and shell commands, joins lines that a configuration format
continues with a backslash, and adds a checksum to findings that are
about a whole file. That is what lets a baseline diff notice a later
edit, since nothing else in such a finding changes with the content. The
modification time would not do, because the owner of a file and root can
set it back.

A shell is noticed by its path: /bin/sh, /bin/bash, or /bin/zsh, also
below /usr. A bare name, dash, ksh, and env bash go unnoticed, unless the
command matches a pattern.

Unit files and autostart entries hold key=value lines, and systemd reads
both with the same parser. It leaves out comment lines, even in the
middle of a continued value, and also ends a line at a carriage return
or a null byte. A desktop that starts the entries itself joins no lines
at all. So a line that begins with a wanted key is always read as a
directive of its own, and any other line as the rest of the one before.
*/

package scanner

import (
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

var systemdLineEnds = strings.NewReplacer("\r", "\n", "\x00", "\n")

type directive struct {
	key   string
	value string
	line  string
}

func IsCommentOrEmpty(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

func joinContinuations(lines []string, glue string) []string {
	text := strings.Join(lines, "\n")
	return strings.Split(
		strings.ReplaceAll(text, "\\\n", glue), "\n",
	)
}

func joinEntries(
	lines []string, startsEntry func(line string) bool,
) []string {
	for i := 1; i < len(lines); i++ {
		if startsEntry(lines[i]) {
			lines[i-1] = strings.TrimRight(lines[i-1], `\`)
		}
	}
	return joinContinuations(lines, " ")
}

func systemdLines(root *Root, path string) []string {
	text := strings.Join(root.ReadLines(path), "\n")
	return strings.Split(systemdLineEnds.Replace(text), "\n")
}

func readDirectives(
	root *Root, path string, pattern *regexp.Regexp,
) []directive {
	lines := slices.DeleteFunc(
		systemdLines(root, path), isUnitComment,
	)

	var directives []directive
	for _, line := range joinEntries(lines, pattern.MatchString) {
		match := pattern.FindStringSubmatch(line)
		if match != nil {
			directives = append(directives, directive{
				key:   match[1],
				value: match[2],
				line:  strings.TrimSpace(line),
			})
		}
	}
	return directives
}

func isUnitComment(line string) bool {
	return strings.IndexAny(strings.TrimSpace(line), "#;") == 0
}

func withChecksum(root *Root, path, evidence string) string {
	sum := root.Checksum(path)
	if sum == "" {
		return evidence
	}
	return evidence + " (sha256 " + sum + ")"
}

func ScanFileForPatterns(
	root *Root, path, scannerName, mitre string,
) []types.Finding {
	return matchLines(
		root.ReadLines(path), path, scannerName, mitre,
	)
}

func matchLines(
	lines []string, path, scannerName, mitre string,
) []types.Finding {
	var findings []types.Finding
	for _, match := range matchShell(lines, MatchLine) {
		findings = append(findings, types.Finding{
			Scanner:  scannerName,
			Severity: match.severity,
			Title:    match.label,
			Path:     path,
			Evidence: strings.TrimSpace(match.text),
			MITRE:    mitre,
		})
	}
	return findings
}

func containsShellCommand(line string) bool {
	shells := []string{
		"/bin/sh", "/bin/bash", "/bin/zsh",
		"/usr/bin/sh", "/usr/bin/bash",
	}
	for _, sh := range shells {
		if strings.Contains(line, sh) {
			return true
		}
	}
	return NetworkToolPattern.MatchString(line) ||
		ScriptLangPattern.MatchString(line)
}
