/*
©AngelaMos | 2026
shell.go

Reads shell scripts by the command instead of by the line

A command goes on when its line ends in a backslash or a pipe. The
backslash disappears together with the end of the line, so even a word
can be split in two. After a pipe, blank lines and comments may stand in
between, and the first comment even on the line of the pipe.

A comment ends with its line, whatever its last character is. But only a
shell can always tell a comment from a # inside quotes. So a continued
command is judged line by line and then as a whole. The whole command is
reported in place of its lines when it is worse than each of them.
Joining lines can therefore add to what is found, and never hides a line
that says enough by itself.

Files with environment variables are read the same way. systemd and
pam_env continue a line of those with a backslash too.
*/

package scanner

import (
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

var (
	commentStart = regexp.MustCompile(`^(?:\S\s+|\s*)#`)
	pipeAtEnd    = regexp.MustCompile(
		`^((?:.*?[^|])?\|&?)\s*(?:#.*)?$`,
	)
)

type shellCommand struct {
	lines []string
	whole string
}

type shellMatch struct {
	text     string
	severity types.Severity
	label    string
}

func matchShell(
	lines []string,
	judge func(line string) (bool, types.Severity, string),
) []shellMatch {
	var matches []shellMatch
	for _, command := range shellCommands(lines) {
		var found []shellMatch
		worst := types.SeverityInfo
		for _, line := range command.lines {
			if matched, sev, label := judge(line); matched {
				found = append(found, shellMatch{
					text: line, severity: sev, label: label,
				})
				worst = max(worst, sev)
			}
		}

		matched, sev, label := judge(command.whole)
		if matched && sev > worst {
			found = []shellMatch{{
				text: command.whole, severity: sev, label: label,
			}}
		}
		matches = append(matches, found...)
	}
	return matches
}

func shellCommands(lines []string) []shellCommand {
	var commands []shellCommand
	for i := 0; i < len(lines); i++ {
		if IsCommentOrEmpty(lines[i]) {
			continue
		}

		command := shellCommand{lines: []string{lines[i]}}
		piece, next := cutShellLine(lines, i)
		pieces := []string{piece}
		for next > 0 {
			i = next
			command.lines = append(command.lines, lines[i])
			piece, next = cutShellLine(lines, i)
			pieces = append(pieces, piece)
		}
		if len(pieces) > 1 {
			command.whole = strings.Join(pieces, "")
		}
		commands = append(commands, command)
	}
	return commands
}

func cutShellLine(lines []string, i int) (piece string, next int) {
	piece, next = lines[i], i+1
	pipe := pipeAtEnd.FindStringSubmatch(piece)
	switch {
	case pipe != nil:
		piece = pipe[1] + " "
		for next < len(lines) &&
			IsCommentOrEmpty(strings.TrimSuffix(lines[next], `\`)) {
			next++
		}
	case endsInBackslash(piece):
		piece = strings.TrimSuffix(piece, `\`)
		if next < len(lines) && startsComment(piece, lines[next]) {
			return piece, 0
		}
	default:
		return piece, 0
	}

	if next == len(lines) {
		return piece, 0
	}
	return piece, next
}

func endsInBackslash(line string) bool {
	backslashes := len(line) - len(strings.TrimRight(line, `\`))
	return backslashes%2 == 1
}

func startsComment(before, line string) bool {
	return commentStart.MatchString(
		before[max(len(before)-1, 0):] + line,
	)
}
