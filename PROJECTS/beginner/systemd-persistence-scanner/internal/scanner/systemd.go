/*
©AngelaMos | 2026
systemd.go

Scans systemd unit files for persistence indicators

Enumerates service, socket, path, and timer units across system and user
directories, parses the directives that run a command, set the
environment, or name a watched path, and flags units that show signs of
attacker installation: suspicious commands, preloaded libraries, a
trigger in a temp directory, world-writable files, and recent
modification timestamps. A timer holds nothing but a schedule, so only
the last two apply to it. Files named by EnvironmentFile directives are
read as well, see envfile.go.

The directories are those systemd loads units from by default. The ones
it fills itself at boot, for generated and transient units, are left
out. So are system.control and system.attached below /run/systemd, and
everything below /run/user. /lib/systemd/system is where units live on
distributions that still keep /lib apart from /usr/lib.

When two of them are the same place, its units are reported under the
one that comes first. systemd installs /etc/xdg/systemd/user as a link
to /etc/systemd/user, and most distributions link /lib to /usr/lib, so
the usual names stand in front.

MITRE ATT&CK:
  T1543.002 - Create or Modify System Process: Systemd Service
  T1053.006 - Scheduled Task/Job: Systemd Timers
*/

package scanner

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	systemdScannerName = "systemd"
	mitreSystemd       = "T1543.002"
	mitreTimer         = "T1053.006"
	mitrePath          = "T1543.002"
	environmentFileKey = "EnvironmentFile"
)

var systemdDirs = []string{
	"/etc/systemd/system.control",
	"/etc/systemd/system",
	"/etc/systemd/system.attached",
	"/run/systemd/system",
	"/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
	"/etc/systemd/user",
	"/etc/xdg/systemd/user",
	"/run/systemd/user",
	"/usr/local/share/systemd/user",
	"/usr/share/systemd/user",
	"/usr/local/lib/systemd/user",
	"/usr/lib/systemd/user",
}

var systemdHomeDirs = []string{
	".config/systemd/user.control",
	".config/systemd/user",
	".local/share/systemd/user",
}

var unitDirective = regexp.MustCompile(
	`^\s*((?:Exec|Environment|Path|DirectoryNotEmpty)\w*)\s*=\s*(.*)`,
)

func init() {
	Register(&SystemdScanner{})
}

type SystemdScanner struct{}

func (s *SystemdScanner) Name() string {
	return systemdScannerName
}

func (s *SystemdScanner) Scan(
	root *Root,
) []types.Finding {
	homes := root.FindUserDirs()
	dirs := slices.Clone(systemdDirs)
	for _, home := range homes {
		for _, dir := range systemdHomeDirs {
			dirs = append(dirs, filepath.Join(home, dir))
		}
	}

	env := &environmentSearch{
		root: root, homes: homes, read: map[string]bool{},
	}
	var findings []types.Finding
	for _, dir := range root.Distinct(dirs) {
		findings = append(findings, s.scanDir(root, dir, env)...)
	}
	return findings
}

func (s *SystemdScanner) scanDir(
	root *Root, dir string, env *environmentSearch,
) []types.Finding {
	var findings []types.Finding

	files := root.ListFiles(dir)
	for _, path := range files {
		ext := filepath.Ext(path)
		if ext != ".service" && ext != ".timer" &&
			ext != ".socket" && ext != ".path" {
			continue
		}

		mitre := mitreSystemd
		switch ext {
		case ".timer":
			mitre = mitreTimer
		case ".path":
			mitre = mitrePath
		}

		findings = append(
			findings,
			s.analyzeUnit(root, path, mitre, env)...,
		)
	}

	entries := root.ListDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), dropInSuffix) {
			dropinDir := filepath.Join(dir, e.Name())
			for _, f := range root.ListFiles(dropinDir) {
				if strings.HasSuffix(f, ".conf") {
					findings = append(
						findings,
						s.analyzeUnit(root, f, mitreSystemd, env)...,
					)
				}
			}
		}
	}

	return findings
}

func (s *SystemdScanner) analyzeUnit(
	root *Root, path, mitre string, env *environmentSearch,
) []types.Finding {
	var findings []types.Finding
	var environmentFiles []string

	for _, d := range readDirectives(root, path, unitDirective) {
		matched, sev, label := MatchLine(d.value)
		if matched {
			findings = append(findings, types.Finding{
				Scanner:  systemdScannerName,
				Severity: sev,
				Title:    "Suspicious " + d.key + ": " + label,
				Path:     path,
				Evidence: d.line,
				MITRE:    mitre,
			})
		}
		if d.key == environmentFileKey {
			environmentFiles = append(environmentFiles, d.value)
		}
	}
	findings = append(
		findings, env.scan(path, mitre, environmentFiles)...,
	)

	if root.IsWorldWritable(path) {
		findings = append(findings, types.Finding{
			Scanner:  systemdScannerName,
			Severity: types.SeverityMedium,
			Title:    "World-writable unit file",
			Path:     path,
			Evidence: "File permissions allow any user to modify this unit",
			MITRE:    mitre,
		})
	}

	if root.ModifiedWithin(path, 24*time.Hour) {
		findings = append(findings, types.Finding{
			Scanner:  systemdScannerName,
			Severity: types.SeverityMedium,
			Title:    "Recently modified unit file",
			Path:     path,
			Evidence: withChecksum(
				root, path, "Modified within the last 24 hours",
			),
			MITRE: mitre,
		})
	}

	return findings
}
