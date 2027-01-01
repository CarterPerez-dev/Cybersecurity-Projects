/*
©AngelaMos | 2026
udev.go

Scans udev rules for persistence through device event triggers

Parses udev rule files for the keys that execute commands on hardware
events: RUN, PROGRAM, and IMPORT{program}. Flags rules pointing to
suspicious paths or containing network tools or a shell named by its
usual path, such as /bin/sh. A rule can hold several commands and is
reported once, for the worst. Stock rules often start a shell in PROGRAM
and IMPORT{program}, so for those two a shell alone does not count.

The value of one key can contain the name of another, so all keys of a
rule are read in order and the others are dropped afterwards. udev skips
comment lines, even inside a continued rule, and ends a rule at a blank
line. It joins the rest without a blank, so a key can be split over two
lines.

MITRE ATT&CK:
  T1546.017 - Event Triggered Execution: Udev Rules
*/

package scanner

import (
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	udevScannerName = "udev"
	mitreUdev       = "T1546.017"
	udevRunKey      = "RUN"
	udevProgramType = "program"
)

var udevDirs = []string{
	"/etc/udev/rules.d",
	"/run/udev/rules.d",
	"/usr/local/lib/udev/rules.d",
	"/usr/lib/udev/rules.d",
	"/lib/udev/rules.d",
}

var udevCommandKeys = []string{udevRunKey, "PROGRAM", "IMPORT"}

var udevPair = regexp.MustCompile(
	`(\w+)(?:\{([^}]*)\})?\s*[-+:=!]?=\s*` +
		`(?:i?ei?"((?:\\.|[^"\\])*)"|i?"((?:\\"|[^"])*)"|([^\s",]+))`,
)

func init() {
	Register(&UdevScanner{})
}

type UdevScanner struct{}

func (u *UdevScanner) Name() string {
	return udevScannerName
}

func (u *UdevScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, dir := range root.Distinct(udevDirs) {
		for _, path := range root.ListFiles(dir) {
			if !strings.HasSuffix(path, ".rules") {
				continue
			}
			findings = append(
				findings,
				u.scanRuleFile(root, path)...,
			)
		}
	}

	return findings
}

func (u *UdevScanner) scanRuleFile(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, rule := range udevRules(systemdLines(root, path)) {
		title, sev := worstUdevCommand(rule)
		if title == "" {
			continue
		}
		findings = append(findings, types.Finding{
			Scanner:  udevScannerName,
			Severity: sev,
			Title:    title,
			Path:     path,
			Evidence: strings.TrimSpace(rule),
			MITRE:    mitreUdev,
		})
	}
	return findings
}

func udevRules(lines []string) []string {
	var parts []string
	for _, line := range lines {
		part := strings.TrimLeft(line, " \t")
		if !strings.HasPrefix(part, "#") {
			parts = append(parts, part)
		}
	}
	return joinContinuations(parts, "")
}

func worstUdevCommand(
	rule string,
) (title string, worst types.Severity) {
	for _, pair := range udevPair.FindAllStringSubmatch(rule, -1) {
		key, keyType := pair[1], pair[2]
		if !slices.Contains(udevCommandKeys, key) ||
			(keyType != "" && keyType != udevProgramType) {
			continue
		}
		command := pair[3] + pair[4] + pair[5]

		matched, sev, label := MatchLine(command)
		found := "Suspicious udev " + key + " directive: " + label
		if !matched && key == udevRunKey {
			matched = containsShellCommand(command)
			sev = types.SeverityMedium
			found = "Udev rule executes command"
		}
		if matched && (title == "" || sev > worst) {
			title, worst = found, sev
		}
	}
	return title, worst
}
