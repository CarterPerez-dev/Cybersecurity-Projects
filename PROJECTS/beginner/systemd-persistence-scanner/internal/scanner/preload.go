/*
©AngelaMos | 2026
preload.go

Scans for LD_PRELOAD and dynamic linker hijacking persistence

Checks /etc/ld.so.preload for entries (almost never legitimate),
scans /etc/ld.so.conf and /etc/ld.so.conf.d/ for library directories in
suspicious paths, and looks for LD_PRELOAD and LD_LIBRARY_PATH settings
in /etc/environment. The second has common legitimate uses, so it is
rated lower.

pam_env reads /etc/environment at login. It joins a line that ends in a
backslash with the next one, and newer versions drop the blanks in
front of that. So the name of a variable can be split in two.

MITRE ATT&CK:
  T1574.006 - Hijack Execution Flow: Dynamic Linker Hijacking
*/

package scanner

import (
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	preloadScannerName = "ld_preload"
	mitrePreload       = "T1574.006"
)

var environmentPatterns = []PatternMatch{
	{
		LDPreloadPattern,
		types.SeverityCritical,
		"LD_PRELOAD in /etc/environment",
	},
	{
		LDLibraryTempPattern,
		types.SeverityHigh,
		"LD_LIBRARY_PATH in /etc/environment",
	},
	{
		LDLibraryPathPattern,
		types.SeverityMedium,
		"LD_LIBRARY_PATH in /etc/environment",
	},
}

func init() {
	Register(&PreloadScanner{})
}

type PreloadScanner struct{}

func (p *PreloadScanner) Name() string {
	return preloadScannerName
}

func (p *PreloadScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	findings = append(
		findings,
		p.scanPreloadFile(root, "/etc/ld.so.preload")...,
	)

	findings = append(
		findings,
		p.scanConfFile(root, "/etc/ld.so.conf")...,
	)
	for _, path := range root.ListFiles("/etc/ld.so.conf.d") {
		findings = append(
			findings,
			p.scanConfFile(root, path)...,
		)
	}

	findings = append(
		findings,
		p.scanEnvironment(root, "/etc/environment")...,
	)

	return findings
}

func (p *PreloadScanner) scanPreloadFile(
	root *Root, path string,
) []types.Finding {
	lines := root.ReadLines(path)
	if lines == nil {
		return nil
	}

	var findings []types.Finding
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		sev := types.SeverityHigh
		if TempDirPattern.MatchString(trimmed) {
			sev = types.SeverityCritical
		}

		findings = append(findings, types.Finding{
			Scanner:  preloadScannerName,
			Severity: sev,
			Title:    "Library in ld.so.preload",
			Path:     path,
			Evidence: trimmed,
			MITRE:    mitrePreload,
		})
	}
	return findings
}

func (p *PreloadScanner) scanConfFile(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, line := range root.ReadLines(path) {
		dir, _, _ := strings.Cut(line, "#")
		if !TempDirPattern.MatchString(strings.TrimSpace(dir) + "/") {
			continue
		}

		findings = append(findings, types.Finding{
			Scanner:  preloadScannerName,
			Severity: types.SeverityHigh,
			Title:    "Library path in temp directory",
			Path:     path,
			Evidence: strings.TrimSpace(line),
			MITRE:    mitrePreload,
		})
	}
	return findings
}

func (p *PreloadScanner) scanEnvironment(
	root *Root, path string,
) []types.Finding {
	lines := root.ReadLines(path)
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}

	var findings []types.Finding
	for _, match := range matchShell(lines, judgeVariable) {
		findings = append(findings, types.Finding{
			Scanner:  preloadScannerName,
			Severity: match.severity,
			Title:    match.label,
			Path:     path,
			Evidence: match.text,
			MITRE:    mitrePreload,
		})
	}
	return findings
}

func judgeVariable(
	line string,
) (matched bool, sev types.Severity, label string) {
	for _, p := range environmentPatterns {
		if p.Pattern.MatchString(line) {
			return true, p.Severity, p.Label
		}
	}
	return false, types.SeverityInfo, ""
}
