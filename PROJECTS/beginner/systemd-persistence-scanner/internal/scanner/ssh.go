/*
©AngelaMos | 2026
ssh.go

Scans SSH configuration and authorized keys for persistence indicators

Checks authorized_keys files for forced command options, sshd_config
for dangerous directives like PermitRootLogin and non-standard
AuthorizedKeysFile paths, and detects ~/.ssh/rc login scripts.

A planted key looks like any other key, so every key without such an
option is listed as information. The list shows the fingerprint, which
is also what sshd writes to its log, and a baseline diff then shows the
keys that were added.

MITRE ATT&CK:
  T1098.004 - Account Manipulation: SSH Authorized Keys
*/

package scanner

import (
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	sshScannerName = "ssh"
	mitreSSH       = "T1098.004"
)

var sshKeyOptions = []struct{ option, title string }{
	{"command=", "Forced command in authorized_keys"},
	{"environment=", "Environment override in authorized_keys"},
}

var (
	sshKeyBlob = regexp.MustCompile(`\bAAAA[0-9A-Za-z+/]+={0,2}`)
	sshdOption = regexp.MustCompile(`^\s*(\w+)\s*=?\s*(.*)`)
	sshdQuotes = strings.NewReplacer(`"`, "", `'`, "")

	standardKeysFile = regexp.MustCompile(
		`^((%h/|/home/%u/)?\.ssh/authorized_keys2?|(?i:none))$`,
	)
)

func init() {
	Register(&SSHScanner{})
}

type SSHScanner struct{}

func (s *SSHScanner) Name() string {
	return sshScannerName
}

func (s *SSHScanner) Scan(
	root *Root,
) []types.Finding {
	var findings []types.Finding

	for _, home := range root.FindUserDirs() {
		findings = append(
			findings,
			s.scanAuthorizedKeys(
				root,
				filepath.Join(
					home, ".ssh", "authorized_keys",
				),
			)...,
		)
		findings = append(
			findings,
			s.scanAuthorizedKeys(
				root,
				filepath.Join(
					home, ".ssh", "authorized_keys2",
				),
			)...,
		)

		rc := filepath.Join(home, ".ssh", "rc")
		if root.FileExists(rc) {
			findings = append(findings, types.Finding{
				Scanner:  sshScannerName,
				Severity: types.SeverityMedium,
				Title:    "SSH rc script detected",
				Path:     rc,
				Evidence: withChecksum(
					root, rc,
					"~/.ssh/rc executes on every SSH login",
				),
				MITRE: mitreSSH,
			})
			findings = append(
				findings,
				ScanFileForPatterns(
					root, rc, sshScannerName, mitreSSH,
				)...,
			)
		}
	}

	findings = append(
		findings,
		s.scanSSHDConfig(root, "/etc/ssh/sshd_config")...,
	)

	for _, path := range root.ListFiles("/etc/ssh/sshd_config.d") {
		findings = append(
			findings,
			s.scanSSHDConfig(root, path)...,
		)
	}

	return findings
}

func (s *SSHScanner) scanAuthorizedKeys(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, line := range root.ReadLines(path) {
		if IsCommentOrEmpty(line) {
			continue
		}
		trimmed := strings.TrimSpace(line)

		dangerous := false
		for _, known := range sshKeyOptions {
			if !strings.Contains(
				strings.ToLower(trimmed), known.option,
			) {
				continue
			}
			dangerous = true
			findings = append(findings, types.Finding{
				Scanner:  sshScannerName,
				Severity: types.SeverityHigh,
				Title:    known.title,
				Path:     path,
				Evidence: trimmed,
				MITRE:    mitreSSH,
			})
		}

		if !dangerous {
			findings = append(findings, types.Finding{
				Scanner:  sshScannerName,
				Severity: types.SeverityInfo,
				Title:    "SSH key authorized for login",
				Path:     path,
				Evidence: sshKeyBlob.ReplaceAllStringFunc(
					trimmed, keyFingerprint,
				),
				MITRE: mitreSSH,
			})
		}
	}
	return findings
}

func keyFingerprint(blob string) string {
	key, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return blob
	}
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (s *SSHScanner) scanSSHDConfig(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, line := range root.ReadLines(path) {
		title, sev := judgeSSHDOption(parseSSHDOption(line))
		if title == "" {
			continue
		}
		findings = append(findings, types.Finding{
			Scanner:  sshScannerName,
			Severity: sev,
			Title:    title,
			Path:     path,
			Evidence: strings.TrimSpace(line),
			MITRE:    mitreSSH,
		})
	}
	return findings
}

func parseSSHDOption(line string) (keyword string, args []string) {
	option := sshdOption.FindStringSubmatch(sshdQuotes.Replace(line))
	if option == nil {
		return "", nil
	}
	for _, arg := range strings.Fields(option[2]) {
		if strings.HasPrefix(arg, "#") {
			break
		}
		args = append(args, arg)
	}
	return strings.ToLower(option[1]), args
}

func judgeSSHDOption(
	keyword string, args []string,
) (title string, sev types.Severity) {
	if len(args) == 0 {
		return "", types.SeverityInfo
	}

	switch keyword {
	case "permitrootlogin":
		if strings.EqualFold(args[0], "yes") {
			return "PermitRootLogin enabled", types.SeverityMedium
		}
	case "authorizedkeysfile":
		if slices.ContainsFunc(args, isNonStandardKeysFile) {
			return "Non-standard AuthorizedKeysFile path",
				types.SeverityHigh
		}
	case "authorizedkeyscommand":
		if strings.EqualFold(args[0], "none") {
			break
		}
		sev = types.SeverityMedium
		if TempDirPattern.MatchString(args[0]) {
			sev = types.SeverityHigh
		}
		return "AuthorizedKeysCommand supplies login keys", sev
	}
	return "", types.SeverityInfo
}

func isNonStandardKeysFile(path string) bool {
	return !standardKeysFile.MatchString(path)
}
