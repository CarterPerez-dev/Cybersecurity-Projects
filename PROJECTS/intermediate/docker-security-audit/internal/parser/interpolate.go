/*
©AngelaMos | 2026
interpolate.go

Variable references in compose values

Compose fills in variables before it uses a value. Their values are not
in the file, but an inline default is, and it is in effect whenever the
variable is not set:

  ${NAME:-text} ${NAME-text}  text
  ${NAME:+text} ${NAME+text}  text, which applies once NAME is set
  $NAME ${NAME}               not in the file, kept as ${NAME}
  ${NAME:?why} ${NAME?why}    not in the file, kept as ${NAME}
  $$                          a literal dollar sign

Key exports:
  LiteralParts - the text of a value that is written in the file

Connects to:
  composetree.go - applies interpolate to every value in the tree
  analyzer/compose.go - tells secrets in the file from references to them
*/

package parser

import (
	"regexp"
	"strings"
)

var (
	variableName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)
	unknownVariable  = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)
	defaultOperators = []string{":-", "-", ":+", "+"}
)

func LiteralParts(value string) []string {
	return unknownVariable.Split(value, -1)
}

func interpolate(value string) string {
	var text strings.Builder
	for {
		before, after, found := strings.Cut(value, "$")
		text.WriteString(before)
		if !found {
			return text.String()
		}

		switch {
		case strings.HasPrefix(after, "$"):
			text.WriteString("$")
			value = after[1:]
		case strings.HasPrefix(after, "{"):
			end := closingBrace(after)
			text.WriteString(expand(after[1:end]))
			value = after[min(end+1, len(after)):]
		case variableName.MatchString(after):
			name := variableName.FindString(after)
			text.WriteString(expand(name))
			value = after[len(name):]
		default:
			text.WriteString("$")
			value = after
		}
	}
}

func expand(expression string) string {
	name := variableName.FindString(expression)
	for _, operator := range defaultOperators {
		text, ok := strings.CutPrefix(expression[len(name):], operator)
		if ok {
			return interpolate(text)
		}
	}
	return "${" + name + "}"
}

func closingBrace(s string) int {
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(s)
}
