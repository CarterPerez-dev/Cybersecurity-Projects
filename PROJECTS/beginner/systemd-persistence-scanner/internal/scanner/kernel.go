/*
©AngelaMos | 2026
kernel.go

Scans kernel module configuration for persistence indicators

Lists every module that the modules-load.d directories below /etc, /run,
/usr, and /lib load at boot, and checks the modprobe.d directories there
for install and remove hooks, which run a command when a module is loaded
or unloaded. A hook is reported when its command matches a pattern or
names a shell by its usual path, such as /bin/sh. Debian links
/etc/modules into modules-load.d, so a list that has two names is read
once. systemd reads these lists, and with the same line ends and comments
as in a unit file.

In modprobe.d a backslash continues a line or quotes the next character.
kmod resolves both before it splits a line into fields, so the same is
done here.

MITRE ATT&CK:
  T1547.006 - Boot or Logon Autostart Execution: Kernel Modules and Extensions
*/

package scanner

import (
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	kernelScannerName = "kernel"
	mitreKernel       = "T1547.006"
	hookCommandField  = 2
)

var modulesLoadDirs = []string{
	"/etc/modules-load.d",
	"/run/modules-load.d",
	"/usr/local/lib/modules-load.d",
	"/usr/lib/modules-load.d",
	"/lib/modules-load.d",
}

var modprobeDirs = []string{
	"/etc/modprobe.d",
	"/run/modprobe.d",
	"/usr/local/lib/modprobe.d",
	"/usr/lib/modprobe.d",
	"/lib/modprobe.d",
}

var modprobeEscape = regexp.MustCompile(`(?s)\\(.)`)

func init() {
	Register(&KernelScanner{})
}

type KernelScanner struct{}

func (k *KernelScanner) Name() string {
	return kernelScannerName
}

func (k *KernelScanner) Scan(
	root *Root,
) []types.Finding {
	moduleLists := []string{"/etc/modules"}
	for _, dir := range modulesLoadDirs {
		moduleLists = append(moduleLists, root.ListFiles(dir)...)
	}

	var findings []types.Finding
	for _, path := range root.Distinct(moduleLists) {
		findings = append(
			findings,
			k.scanModulesFile(root, path)...,
		)
	}

	for _, dir := range root.Distinct(modprobeDirs) {
		for _, path := range root.ListFiles(dir) {
			findings = append(
				findings,
				k.scanModprobeConf(root, path)...,
			)
		}
	}

	return findings
}

func (k *KernelScanner) scanModulesFile(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, line := range systemdLines(root, path) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || isUnitComment(trimmed) {
			continue
		}

		findings = append(findings, types.Finding{
			Scanner:  kernelScannerName,
			Severity: types.SeverityInfo,
			Title:    "Kernel module loaded at boot",
			Path:     path,
			Evidence: trimmed,
			MITRE:    mitreKernel,
		})
	}
	return findings
}

func (k *KernelScanner) scanModprobeConf(
	root *Root, path string,
) []types.Finding {
	var findings []types.Finding
	for _, line := range modprobeLines(root.ReadLines(path)) {
		hook, cmd := moduleHook(line)
		if hook == "" {
			continue
		}

		matched, sev, _ := MatchLine(cmd)
		if !matched && !containsShellCommand(cmd) {
			continue
		}

		findings = append(findings, types.Finding{
			Scanner:  kernelScannerName,
			Severity: max(sev, types.SeverityHigh),
			Title:    "Module " + hook + " hook runs shell command",
			Path:     path,
			Evidence: strings.TrimSpace(line),
			MITRE:    mitreKernel,
		})
	}
	return findings
}

func modprobeLines(lines []string) []string {
	text := modprobeEscape.ReplaceAllStringFunc(
		strings.Join(lines, "\n"),
		func(escape string) string {
			return strings.TrimPrefix(escape[1:], "\n")
		},
	)
	return strings.Split(text, "\n")
}

func moduleHook(line string) (hook, cmd string) {
	fields := strings.Fields(line)
	if len(fields) <= hookCommandField ||
		(fields[0] != "install" && fields[0] != "remove") {
		return "", ""
	}
	return fields[0], strings.Join(fields[hookCommandField:], " ")
}
