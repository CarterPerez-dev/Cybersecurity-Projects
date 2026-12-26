/*
©AngelaMos | 2026
xdg.go

Scans XDG autostart entries for persistence through desktop login

Parses .desktop files in system and user autostart directories for
suspicious Exec= directives that run on graphical session login.

MITRE ATT&CK:
  T1547.013 - Boot or Logon Autostart Execution: XDG Autostart Entries
*/

package scanner

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	xdgScannerName = "xdg"
	mitreXDG       = "T1547.013"
)

var desktopExec = regexp.MustCompile(`^\s*(Exec)\s*=\s*(.*)`)

func init() {
	Register(&XDGScanner{})
}

type XDGScanner struct{}

func (x *XDGScanner) Name() string {
	return xdgScannerName
}

func (x *XDGScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	findings = append(
		findings,
		x.scanAutostartDir(root, "/etc/xdg/autostart")...,
	)

	for _, home := range root.FindUserDirs() {
		userDir := filepath.Join(
			home, ".config", "autostart",
		)
		findings = append(
			findings,
			x.scanAutostartDir(root, userDir)...,
		)
	}

	return findings
}

func (x *XDGScanner) scanAutostartDir(
	root *Root, dir string,
) []types.Finding {
	var findings []types.Finding

	for _, path := range root.ListFiles(dir) {
		if !strings.HasSuffix(path, ".desktop") {
			continue
		}
		findings = append(
			findings,
			x.analyzeDesktop(root, path)...,
		)
	}

	return findings
}

func (x *XDGScanner) analyzeDesktop(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, exec := range readDirectives(root, path, desktopExec) {
		matched, sev, label := MatchLine(exec.value)
		if matched {
			findings = append(findings, types.Finding{
				Scanner:  xdgScannerName,
				Severity: sev,
				Title:    "Suspicious XDG autostart: " + label,
				Path:     path,
				Evidence: exec.line,
				MITRE:    mitreXDG,
			})
		}
	}

	return findings
}
