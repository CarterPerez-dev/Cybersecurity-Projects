/*
©AngelaMos | 2026
commands.go

ATT&CK classification of shell command lines

Splits a line into the commands it runs and looks up each program by
its name, so "stop" is not read as "top" and "unzip a.zip" is not read
as "ip a". Words that only introduce a program, such as sudo, busybox
or then, are skipped together with their options, and a script passed
to "sh -c" is split again. Paths and the names of miners are matched as
text, because they can appear anywhere in a command.

An option such as -u in "sudo -u root id" takes the next word as its
value. The letters of those options are listed with each introducer.
*/

package mitre

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	shellSeparators = ";&|()`\n"
	evalBuiltin     = "eval"
)

var (
	shellToken = regexp.MustCompile(
		"(?:\\\\.|\"[^\"]*\"|'[^']*'|[^\\s;&|()`\"'\\\\])+|[;&|()`\n]",
	)
	shellQuotes = strings.NewReplacer(`"`, "", `'`, "", `\`, "")

	shells       = []string{"sh", "bash", "dash", "ash", "zsh", "ksh", "su"}
	scriptOption = regexp.MustCompile(`^-\w*c\w*$`)

	introducers = map[string]string{
		"sudo": "CDRTUghprtu", "env": "Cau", "exec": "a", "nice": "n",
		"time": "fo", "timeout": "ks", "xargs": "EILPadns",
		"nohup": "", "busybox": "", "command": "", "setsid": "",
		"subsystem": "", "if": "", "then": "", "else": "", "elif": "",
		"do": "", "while": "", "until": "", "!": "", "{": "",
	}
)

var programTechniques = invert(map[string][]string{
	systemInformation: {
		"uname", "hostname", "whoami", "id",
		"lsblk", "lscpu", "dmidecode",
	},
	fileDiscovery: {
		"ls", "dir", "find", "locate", "cat", "head", "tail",
	},
	networkConfiguration: {
		"ifconfig", "ip", "netstat", "ss", "arp", "route",
	},
	processDiscovery: {
		"ps", "top", "htop", "pstree", "pgrep", "w",
	},
	toolTransfer: {
		"wget", "curl", "fetch", "tftp", "scp", "sftp",
		"ftp", "ftpget", "lwp-download",
	},
	cronJob: {"crontab"},
})

var textTechniques = map[string][]string{
	systemInformation: {
		"/etc/passwd", "/etc/shadow", "/etc/os-release",
		"/proc/version", "/proc/cpuinfo", "/proc/meminfo",
	},
	cronJob: {"/etc/cron", "/var/spool/cron"},
	resourceHijacking: {
		"xmrig", "minerd", "cpuminer", "stratum+tcp",
		"cryptonight", "randomx", "kthreadd", "dota", ".x11-unix",
	},
}

func invert(programs map[string][]string) map[string]string {
	techniques := make(map[string]string)
	for technique, names := range programs {
		for _, name := range names {
			techniques[name] = technique
		}
	}
	return techniques
}

func classifyCommand(line string) []string {
	matches := []string{unixShell}

	for _, program := range programsIn(line) {
		if technique, known := programTechniques[program]; known {
			matches = append(matches, technique)
		}
	}

	lower := strings.ToLower(line)
	for technique, texts := range textTechniques {
		if slices.ContainsFunc(texts, func(text string) bool {
			return strings.Contains(lower, text)
		}) {
			matches = append(matches, technique)
		}
	}

	slices.Sort(matches)
	return slices.Compact(matches)
}

func programsIn(line string) []string {
	var found []string
	var program, previous, valueOptions string

	for _, token := range shellToken.FindAllString(line, -1) {
		if strings.Contains(shellSeparators, token) {
			program, previous, valueOptions = "", "", ""
			continue
		}

		word := shellQuotes.Replace(token)
		switch {
		case program == "" && !takesValue(previous, valueOptions):
			name := programName(word)
			if options, introduces := introducers[name]; introduces {
				valueOptions = options
			} else if name != "" {
				program = name
				found = append(found, name)
			}
		case program == evalBuiltin, slices.Contains(shells, program) &&
			scriptOption.MatchString(previous):
			found = append(found, programsIn(word)...)
		}
		previous = word
	}

	return found
}

func takesValue(option, valueOptions string) bool {
	first := strings.IndexAny(option, valueOptions)
	return strings.HasPrefix(option, "-") && first == len(option)-1
}

func programName(word string) string {
	if redirect := strings.IndexAny(word, "<>"); redirect >= 0 {
		word = word[:redirect]
	}

	isOptionOrNumber := strings.IndexAny(word, "-0123456789") == 0
	if word == "" || isOptionOrNumber || strings.Contains(word, "=") {
		return ""
	}
	return path.Base(word)
}
