/*
©AngelaMos | 2026
downloads.go

Detection of shell commands that run what they download

Four forms hand a curl or wget download straight to an interpreter,
with no chance to check it first:

  curl ... | sh                piped, possibly through other commands
  sh -c "$(curl ...)"          substituted into code to run
  bash <<< "$(curl ...)"       put on standard input as a here-string
  bash <(curl ...)             read as a script file

In a pipe, the download can be one of several commands in a group, as in
{ curl ...; } | sh, and other programs can stand in front of the shell.
sudo, env, or nohup take options at most. timeout and gosu need one word
more. xargs turns its input into arguments, so the shell only runs the
download if its last option is -c.

An interpreter that is given its own program treats the download as data
(python3 -m json.tool, perl -pe, bash script.sh), so only one that reads
its program from standard input counts as the end of a pipe.

Key exports:
  RunsDownload - true if a shell command runs what it downloads

Connects to:
  analyzer/dockerfile.go - checks RUN instructions
*/

package rules

import (
	"regexp"
	"slices"
	"strings"
)

const (
	quotedText = `"[^"\n]*"|'[^'\n]*'`
	stepText   = `(?:` + quotedText + `|[^|;&\n"']|&[^&|;\n"'])`
	groupEnd   = `(?:(?:` + quotedText + `|\$\{[^}\n]*\}|[^(){}\n"'])*` +
		`[)}]["']?)?`
	fetchedOutput = `\b(?:curl|wget)\b` + groupEnd + stepText + `*\|&?` +
		`(?:` + stepText + `+\|&?)*[\s({]*`

	options      = `(?:-\S*[ugaknos]\s+\S+\s+|-\S+\s+)*`
	shellStarter = `(?:(?:\S*/)?(?:` +
		`(?:sudo|doas|runuser|env|exec|command|nohup|nice|time|setsid` +
		`|stdbuf|busybox)\s+` + options +
		`|(?:timeout|gosu|su-exec|chroot)\s+` + options + `\S+\s+` +
		`|su\s+(?:[\w-]+\s+)*-c\s+["']?)` +
		`|\w+=(?:` + quotedText + `|\S*)\s+)*`

	nameStart   = `(?:^|[^\w.-])`
	shellName   = `(?:ba|da|z|k|a|fi)?sh`
	shellBinary = `["']?(?:(?:\S*/)?` + shellName + `|\$\{?SHELL\}?)["']?`
	shellFlags  = `(?:\s+(?:-[abd-mo-zA-Z]*(?:o\s+\w+)?|--[a-z-]+))*`
	scriptName  = `python[\d.]*|perl|ruby|node|php`

	endOfStep    = `\s*(?:$|[\n;&|)>#"'\\` + "`" + `]|\d>)`
	readsStdin   = `\s+(?:--?|/dev/stdin)(?:\s|` + endOfStep + `)`
	shellStdin   = `\s+(?:-[abd-mo-zA-Z]*s|/dev/stdin)(?:\s|` + endOfStep + `)`
	commandInput = `\s*["']?\s*(?:\$\(|` + "`" + `)\s*(?:curl|wget)\b`
)

var downloadRunners = []*regexp.Regexp{
	regexp.MustCompile(
		fetchedOutput + shellStarter + `(?:` +
			shellBinary + shellFlags + `(?:` + shellStdin +
			`|(?:\s+--?)?` + endOfStep + `)` +
			`|(?:\S*/)?(?:` + scriptName + `)` +
			`(?:` + readsStdin + `|` + endOfStep + `))`,
	),
	regexp.MustCompile(
		fetchedOutput + `(?:\S*/)?xargs\s+(?:-\S+\s+(?:\S+\s+)?)*` +
			shellStarter + shellBinary + `(?:\s+-\w+)*?\s+-\w*c` +
			`(?:["'\\]|\s*(?:["']?\{\}["']?\s*)?(?:$|[\n;&|)>#]))`,
	),
	regexp.MustCompile(
		nameStart + `(?:(?:` + shellName + `|` + scriptName +
			`|\$\{?SHELL\}?)["']?\s+(?:-\S+\s+)*-\w*[cer]|eval)\s` +
			commandInput,
	),
	regexp.MustCompile(
		nameStart + `(?:` + shellName + `(?:\s+-\S+)*` +
			`|(?:source|\.)\s+/dev/stdin)\s*<<<` + commandInput,
	),
	regexp.MustCompile(
		nameStart + `(?:` + shellName + `|` + scriptName + `|source|\.)` +
			`\s+(?:-\S+\s+)*(?:<\s*)?<\(\s*(?:curl|wget)\b`,
	),
}

func RunsDownload(command string) bool {
	command = strings.ReplaceAll(command, "\\\n", " ")
	return slices.ContainsFunc(
		downloadRunners,
		func(pattern *regexp.Regexp) bool {
			return pattern.MatchString(command)
		},
	)
}
