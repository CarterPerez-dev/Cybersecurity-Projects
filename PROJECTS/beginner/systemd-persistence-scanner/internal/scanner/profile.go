/*
©AngelaMos | 2026
profile.go

Scans shell initialization files for injected persistence commands

Checks the startup and logout files of bash and zsh, system-wide and per
user, for suspicious patterns: network callbacks, encoded payloads,
alias hijacking, PATH manipulation, LD_PRELOAD exports, and background
process launchers. The lists hold most of the files that both shells read
by themselves or that stock files of Debian, Fedora, and openSUSE source.

Among the gaps, which nothing records, are ~/.zcompdump, ~/.i18n and
/etc/locale.conf on Fedora and openSUSE, all of /etc/bash on Alpine,
Void, and Gentoo, and on openSUSE ~/.bash.expert, /etc/sh.shrc.local, the
two command_not_found files in /etc, and all of /usr/etc. bash-completion
reads more than completion.go searches, and ZDOTDIR, BASH_ENV, and ENV
can lead a shell to files in any other place. The compiled form of a zsh
file, such as ~/.zshrc.zwc, is not searched either. zsh runs it instead
of the file itself when it is newer.

MITRE ATT&CK:
  T1546.004 - Event Triggered Execution: Unix Shell Configuration Modification
*/

package scanner

import (
	"path/filepath"
	"slices"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	profileScannerName = "profile"
	mitreProfile       = "T1546.004"
	userBashrcDir      = ".bashrc.d"
)

var systemProfiles = []string{
	"/etc/profile",
	"/etc/profile.local",
	"/etc/bashrc",
	"/etc/bash.bashrc",
	"/etc/bash.bashrc.local",
	"/etc/bash.bash_logout",
	"/etc/zshenv",
	"/etc/zprofile",
	"/etc/zshrc",
	"/etc/zlogin",
	"/etc/zlogout",
	"/etc/zsh/zshenv",
	"/etc/zsh/zprofile",
	"/etc/zsh/zshrc",
	"/etc/zsh/zlogin",
	"/etc/zsh/zlogout",
	"/etc/zsh.zshrc.local",
}

var userProfileFiles = []string{
	".profile",
	".alias",
	".bash_aliases",
	".bash_login",
	".bash_logout",
	".bash_profile",
	".bashrc",
	".zshenv",
	".zprofile",
	".zshrc",
	".zlogin",
	".zlogout",
}

func init() {
	Register(&ProfileScanner{})
}

type ProfileScanner struct{}

func (p *ProfileScanner) Name() string {
	return profileScannerName
}

func (p *ProfileScanner) Scan(
	root *Root,
) []types.Finding {
	paths := slices.Concat(
		systemProfiles, root.ListFiles("/etc/profile.d"),
	)
	for _, home := range root.FindUserDirs() {
		for _, name := range userProfileFiles {
			paths = append(paths, filepath.Join(home, name))
		}
		paths = append(
			paths, root.ListFiles(filepath.Join(home, userBashrcDir))...,
		)
	}

	var findings []types.Finding
	for _, path := range paths {
		findings = append(
			findings,
			ScanFileForPatterns(
				root, path, profileScannerName, mitreProfile,
			)...,
		)
	}
	return findings
}
