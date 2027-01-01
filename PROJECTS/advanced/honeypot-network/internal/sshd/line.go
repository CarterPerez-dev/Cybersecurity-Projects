/*
©AngelaMos | 2026
line.go

Splits a command line into the commands that a shell would run

Bots send several commands in one line, such as "uname -a; id", and
compare the answer with that of a real system. A line is split at the
separators outside of quotes, and a command after && or || depends on
the status of the one before. Filters such as grep are not emulated,
so a pipeline shows the output of its first command.
*/

package sshd

import "regexp"

const (
	afterSuccess = "&&"
	afterFailure = "||"
	pipe         = "|"
)

var (
	lineToken = regexp.MustCompile(
		`(?:\\.|"[^"]*"|'[^']*'|[<>]&|&>|[^\s;&|"'\\])+|&&|\|\||[;&|\n]`,
	)
	quotedText = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
)

type lineCommand struct {
	separator string
	words     []string
}

func splitLine(line string) []lineCommand {
	var commands []lineCommand
	var current lineCommand
	piped := false

	for _, token := range lineToken.FindAllString(line, -1) {
		switch token {
		case pipe:
			piped = true
		case afterSuccess, afterFailure, ";", "&", "\n":
			commands = append(commands, current)
			current = lineCommand{separator: token}
			piped = false
		default:
			if !piped {
				word := quotedText.ReplaceAllString(token, "$1$2")
				current.words = append(current.words, word)
			}
		}
	}
	return append(commands, current)
}

func (c lineCommand) runsAfter(status int) bool {
	switch {
	case len(c.words) == 0:
		return false
	case c.separator == afterSuccess:
		return status == 0
	case c.separator == afterFailure:
		return status != 0
	default:
		return true
	}
}
