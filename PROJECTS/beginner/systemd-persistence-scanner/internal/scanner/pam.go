/*
©AngelaMos | 2026
pam.go

Scans PAM configuration for authentication backdoor indicators

Checks every service file for pam_exec.so entries that run custom
scripts and for auth stacks that pam_permit.so opens to any credential.
A finding about an open stack names a line of the service's own file.
Services that are only open because of a shared file are left out when
that file has a finding of its own.

Some stacks are shipped open: those a display manager uses for its
greeter and for automatic login, and those Arch and openSUSE have for
programs that log nobody in. Those are listed as information, unless a
service that does log people in includes one.

MITRE ATT&CK:
  T1556.003 - Modify Authentication Process: Pluggable Authentication Modules
*/

package scanner

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	pamScannerName = "pam"
	mitrePAM       = "T1556.003"
)

var pamShippedOpen = []string{
	"-autologin",
	"-greeter",
	"-launch-environment",
	"/newusers",
	"/system-services",
}

func init() {
	Register(&PAMScanner{})
}

type PAMScanner struct{}

func (p *PAMScanner) Name() string {
	return pamScannerName
}

func (p *PAMScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, dir := range pamDirs {
		for _, path := range root.ListFiles(dir) {
			findings = append(
				findings,
				p.scanPamConfig(root, path)...,
			)
		}
	}

	return findings
}

func (p *PAMScanner) scanPamConfig(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, rule := range pamRules(root.ReadLines(path)) {
		if !strings.Contains(rule, "pam_exec.so") {
			continue
		}

		sev := types.SeverityMedium
		if NetworkToolPattern.MatchString(rule) ||
			TempDirPattern.MatchString(rule) {
			sev = types.SeverityHigh
		}

		findings = append(findings, types.Finding{
			Scanner:  pamScannerName,
			Severity: sev,
			Title:    "pam_exec.so runs external command",
			Path:     path,
			Evidence: rule,
			MITRE:    mitrePAM,
		})
	}

	for _, line := range openingLines(root, path) {
		findings = append(findings, types.Finding{
			Scanner:  pamScannerName,
			Severity: permitSeverity(path),
			Title:    "pam_permit.so in auth context (accepts any credential)",
			Path:     path,
			Evidence: line,
			MITRE:    mitrePAM,
		})
	}
	return findings
}

func openingLines(root *Root, path string) []string {
	var lines []string
	reported := map[string]bool{path: false}
	for _, rule := range openingRules(authStack(root, path)) {
		elsewhere, checked := reported[rule.file]
		if !checked {
			elsewhere = hasOwnFinding(root, rule.file)
			reported[rule.file] = elsewhere
		}
		if !elsewhere && !slices.Contains(lines, rule.line) {
			lines = append(lines, rule.line)
		}
	}
	return lines
}

func hasOwnFinding(root *Root, path string) bool {
	return slices.Contains(pamDirs, filepath.Dir(path)) &&
		permitSeverity(path) == types.SeverityHigh &&
		len(openingRules(authStack(root, path))) > 0
}

func permitSeverity(path string) types.Severity {
	for _, suffix := range pamShippedOpen {
		if strings.HasSuffix(path, suffix) {
			return types.SeverityInfo
		}
	}
	return types.SeverityHigh
}
