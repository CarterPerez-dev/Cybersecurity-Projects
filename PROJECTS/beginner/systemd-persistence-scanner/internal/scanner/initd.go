/*
©AngelaMos | 2026
initd.go

Scans SysV init scripts and rc.local for persistence indicators

Checks the scripts in /etc/init.d/ for suspicious commands and
/etc/rc.local for any executable content beyond comments, and flags
those that any user can edit. Legacy persistence mechanism that still
works on many modern Linux distributions.

MITRE ATT&CK:
  T1037.004 - Boot or Logon Initialization Scripts: RC Scripts
*/

package scanner

import (
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	initdScannerName = "initd"
	mitreInitd       = "T1037.004"
	rcLocalPath      = "/etc/rc.local"
)

func init() {
	Register(&InitdScanner{})
}

type InitdScanner struct{}

func (i *InitdScanner) Name() string {
	return initdScannerName
}

func (i *InitdScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, path := range root.ListFiles("/etc/init.d") {
		findings = append(
			findings,
			ScanFileForPatterns(
				root, path, initdScannerName, mitreInitd,
			)...,
		)
		findings = append(
			findings,
			i.checkPermissions(root, path, "init.d script")...,
		)
	}

	findings = append(
		findings,
		i.scanRcLocal(root, rcLocalPath)...,
	)
	findings = append(
		findings,
		i.checkPermissions(root, rcLocalPath, "rc.local")...,
	)

	return findings
}

func (i *InitdScanner) checkPermissions(
	root *Root, path, kind string,
) []types.Finding {
	if !root.IsWorldWritable(path) {
		return nil
	}

	return []types.Finding{{
		Scanner:  initdScannerName,
		Severity: types.SeverityMedium,
		Title:    "World-writable " + kind,
		Path:     path,
		Evidence: "Any user can modify this init script",
		MITRE:    mitreInitd,
	}}
}

func (i *InitdScanner) scanRcLocal(
	root *Root, path string,
) []types.Finding {
	lines := root.ReadLines(path)
	if lines == nil {
		return nil
	}

	hasContent := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" ||
			strings.HasPrefix(trimmed, "#") ||
			trimmed == "exit 0" {
			continue
		}
		hasContent = true
		break
	}

	if !hasContent {
		return nil
	}

	findings := []types.Finding{{
		Scanner:  initdScannerName,
		Severity: types.SeverityMedium,
		Title:    "rc.local contains executable content",
		Path:     path,
		Evidence: withChecksum(
			root, path, "rc.local runs as root at boot",
		),
		MITRE: mitreInitd,
	}}

	findings = append(
		findings,
		ScanFileForPatterns(
			root, path, initdScannerName, mitreInitd,
		)...,
	)

	return findings
}
