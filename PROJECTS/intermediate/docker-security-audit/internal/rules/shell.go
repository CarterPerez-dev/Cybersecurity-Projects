/*
©AngelaMos | 2026
shell.go

Every command that a shell script runs, and who reads what it prints

Only the grammar of the shell says where a command starts and which text is
data, so the script is parsed, with the parser that shfmt uses. The syntax tree
is then read from the end of a pipe to its start:

  curl ... | tee log | sh      sh runs what it reads, and tee passes that on
  cat <<EOF | sh               the heredoc is a script as well
  curl ... | python3 -         an interpreter runs a program, but no commands
  curl ... | sh count.sh       data, because sh has another script

Text can come from a command, as in sh -c "$(curl ...)". A placeholder stands
for what it prints. If the placeholder is where a command starts, the text is
run. In sh -c "V=$(curl ...) make" it is only a value.

The parser does not read everything the way a shell does: it takes every (( for
the start of an expression, wants an operator in $((1 $OP 2)), and takes the key
in ${sums[1.2.3]} for a number. After an error, statementsOf tries once more
with these written differently. An error that is left hides the rest of its
script. Nothing is known about what a variable holds, except for SHELL, and a
file that the script writes and runs later is not read at all.

A hostile file can nest thousands of scripts, and nearly all of its text would
be read once for each. The search ends when it has read maxReads times the
length of the script.

Key exports:
  anyCommand - true if a condition holds for one of the commands

Connects to:
  programs.go - what a command starts or prints
  downloads.go, sudo.go - the conditions
*/

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxReads          = 16
	versionSuffix     = "0123456789."
	unknownText       = "_"
	unknownKey        = "[_]"
	unknownExpression = "((_))"
	placeholderForm   = "_docksec_%d_"
)

type reader int

const (
	nobody reader = iota
	thisShell
	interpreter
	shell
)

var (
	shells = []string{
		"ash", "bash", "dash", "fish", "ksh", "sh", "zsh",
	}
	standardInput  = []string{"/dev/fd/0", "/dev/stdin", "/proc/self/fd/0"}
	standardOutput = []string{"/dev/fd/1", "/dev/stdout", "/proc/self/fd/1"}

	outputOperators = []syntax.RedirOperator{
		syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.DplOut,
		syntax.RdrAll, syntax.AppAll,
	}

	arrayKey    = regexp.MustCompile("\\[[^][\\n\"'`()]+\\]")
	expression  = regexp.MustCompile("\\(\\([^()`;]*\\)\\)")
	negation    = regexp.MustCompile(`!\(([^()]*\s)`)
	indentation = regexp.MustCompile(`(?m)^\t+`)

	escaped          = regexp.MustCompile(`\\(.)`)
	escapedInQuotes  = regexp.MustCompile("\\\\([\\\\\"$`])")
	escapedInHeredoc = regexp.MustCompile("\\\\([\\\\$`])")
)

type condition func(words []string, isRun bool) bool

type search struct {
	holds   condition
	isFound bool
	unread  int
	texts   map[string]syntax.Node
	files   map[string]syntax.Node
	visited map[syntax.Node]bool
}

func anyCommand(script string, holds condition) bool {
	s := &search{
		holds:   holds,
		unread:  maxReads * len(script),
		texts:   map[string]syntax.Node{inputText: nil},
		files:   make(map[string]syntax.Node),
		visited: make(map[syntax.Node]bool),
	}
	for _, name := range standardInput {
		s.files[name] = nil
	}
	s.read(script, nobody)
	return s.isFound
}

func (s *search) read(script string, output reader) (input reader) {
	s.unread -= len(script)
	if s.isFound || s.unread < 0 {
		return nobody
	}
	return s.visitAll(statementsOf(script), output)
}

func statementsOf(script string) []*syntax.Stmt {
	script = strings.ToValidUTF8(script, unknownText)
	statements, err := parseScript(script)
	if err == nil {
		return statements
	}

	script = arrayKey.ReplaceAllString(script, unknownKey)
	script = expression.ReplaceAllString(script, unknownExpression)
	script = negation.ReplaceAllString(script, "! ($1")
	more, err := parseScript(separateSubshells(script))
	if err == nil || len(more) > len(statements) {
		return more
	}
	return statements
}

func parseScript(script string) (statements []*syntax.Stmt, err error) {
	text := strings.NewReader(script)
	for statement, err := range syntax.NewParser().StmtsSeq(text) {
		if err != nil {
			return statements, err
		}
		statements = append(statements, statement)
	}
	return statements, nil
}

func separateSubshells(script string) string {
	var ends []int
	var parts []string
	rest := len(script)
	for i := len(script) - 1; i > 0; i-- {
		switch {
		case script[i] == ')':
			ends = append(ends, i)
		case script[i] == '(' && len(ends) > 0:
			end := ends[len(ends)-1]
			ends = ends[:len(ends)-1]
			isExpression := strings.HasPrefix(script[end:], "))")
			if script[i-1] == '(' && !isExpression {
				parts = append(parts, script[i:rest])
				rest = i
			}
		}
	}
	parts = append(parts, script[:rest])
	slices.Reverse(parts)
	return strings.Join(parts, " ")
}

func (s *search) visitAll(
	statements []*syntax.Stmt,
	output reader,
) (input reader) {
	for _, statement := range statements {
		input = max(input, s.visitStatement(statement, output))
	}
	return input
}

func (s *search) visit(node syntax.Node, output reader) (input reader) {
	syntax.Walk(node, func(child syntax.Node) bool {
		switch child := child.(type) {
		case *syntax.Stmt:
			input = max(input, s.visitStatement(child, output))
		case *syntax.BinaryCmd:
			input = max(input, s.visitPair(child, output))
		case *syntax.CallExpr:
			input = max(input, s.visitCall(child, output))
		case *syntax.CmdSubst, *syntax.ProcSubst:
			input = max(input, s.visitSource(child, nobody))
		default:
			return true
		}
		return false
	})
	return input
}

func (s *search) visitStatement(
	statement *syntax.Stmt,
	output reader,
) (input reader) {
	if slices.ContainsFunc(statement.Redirs, takesOutput) {
		output = nobody
	}
	if statement.Cmd != nil {
		input = s.visit(statement.Cmd, output)
	}
	if redirect := inputOf(statement); redirect != nil {
		input = s.visitInput(redirect, input)
	}
	for _, redirect := range statement.Redirs {
		s.visit(redirect, nobody)
	}
	return input
}

func (s *search) visitPair(
	pair *syntax.BinaryCmd,
	output reader,
) (input reader) {
	input = s.visitStatement(pair.Y, output)
	if pair.Op == syntax.Pipe || pair.Op == syntax.PipeAll {
		return s.visitStatement(pair.X, input)
	}
	return max(input, s.visitStatement(pair.X, output))
}

func (s *search) visitCall(
	call *syntax.CallExpr,
	output reader,
) (input reader) {
	if negated, isNegated := negatedSubshell(call); isNegated {
		return s.read(negated, output)
	}

	var words []string
	for _, word := range call.Args {
		words = append(words, s.textOf(word.Parts, escaped))
	}
	if source, isCommand := substitutedCommand(call); isCommand {
		input = s.visitSource(source, thisShell)
	}
	input = max(input, s.run(words, output))
	for _, assign := range call.Assigns {
		input = max(input, s.visit(assign, nobody))
	}
	for _, word := range call.Args {
		input = max(input, s.visit(word, nobody))
	}
	return input
}

func negatedSubshell(call *syntax.CallExpr) (script string, isNegated bool) {
	if len(call.Args) != 1 {
		return "", false
	}
	pattern, isPattern := call.Args[0].Parts[0].(*syntax.ExtGlob)
	if !isPattern || pattern.Op != syntax.GlobExcept {
		return "", false
	}
	return pattern.Pattern.Value, true
}

func substitutedCommand(
	call *syntax.CallExpr,
) (source *syntax.CmdSubst, isCommand bool) {
	if len(call.Args) == 0 || len(call.Args[0].Parts) != 1 {
		return nil, false
	}
	part := call.Args[0].Parts[0]
	if quoted, isQuoted := part.(*syntax.DblQuoted); isQuoted &&
		len(quoted.Parts) == 1 {
		part = quoted.Parts[0]
	}
	source, isCommand = part.(*syntax.CmdSubst)
	return source, isCommand
}

func (s *search) visitSource(
	source syntax.Node,
	output reader,
) (input reader) {
	if source == nil {
		return output
	}
	if s.visited[source] {
		return nobody
	}

	s.visited[source] = true
	switch source := source.(type) {
	case *syntax.CmdSubst:
		input = s.visitAll(source.Stmts, output)
	case *syntax.ProcSubst:
		input = s.visitAll(source.Stmts, output)
	}
	return input
}

func takesOutput(redirect *syntax.Redirect) bool {
	if redirect.N != nil && redirect.N.Value != "1" {
		return false
	}
	target := redirect.Word.Lit()
	staysWhereItIs := slices.Contains(standardOutput, target) ||
		redirect.Op == syntax.DplOut && target == "1"
	return slices.Contains(outputOperators, redirect.Op) && !staysWhereItIs
}

func inputOf(statement *syntax.Stmt) *syntax.Redirect {
	for _, redirect := range slices.Backward(statement.Redirs) {
		if redirect.N != nil && redirect.N.Value != "0" {
			continue
		}
		switch redirect.Op {
		case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			return redirect
		}
	}
	return nil
}

func (s *search) visitInput(
	redirect *syntax.Redirect,
	by reader,
) (input reader) {
	switch {
	case redirect.Op == syntax.RdrIn:
		return s.runFile(s.textOf(redirect.Word.Parts, escaped), by)
	case redirect.Op == syntax.WordHdoc:
		s.runText(s.textOf(redirect.Word.Parts, escaped), by)
	case redirect.Hdoc != nil:
		s.runText(s.heredocText(redirect), by)
	}
	return nobody
}

func (s *search) heredocText(redirect *syntax.Redirect) string {
	delimiter := redirect.Word.Lit()
	text := redirect.Hdoc.Lit()
	if delimiter != "" && !strings.Contains(delimiter, `\`) {
		text = s.textOf(redirect.Hdoc.Parts, escapedInHeredoc)
	}
	if redirect.Op == syntax.DashHdoc {
		text = indentation.ReplaceAllString(text, "")
	}
	return text
}

func (s *search) run(words []string, output reader) (input reader) {
	for _, word := range words {
		s.unread -= len(word)
	}
	if s.isFound || s.unread < 0 || len(words) == 0 {
		return nobody
	}
	if source, isText := s.texts[words[0]]; isText {
		return s.visitSource(source, shell)
	}

	program, arguments := path.Base(words[0]), words[1:]
	if program == "echo" || program == "printf" {
		if output != nobody {
			s.runText(printedText(program, arguments, s.unread), output)
		}
		if slices.ContainsFunc(arguments, holdsInput) {
			return output
		}
		return nobody
	}

	s.isFound = s.holds(words, output > thisShell)
	switch {
	case program == "find":
		for _, command := range startedByFind(arguments) {
			input = max(input, s.run(command, output))
		}
		return input
	case isShell(program):
		return s.runShell(arguments, output)
	case slices.Contains(accountPrograms, program):
		return nobody
	}
	language := strings.TrimRight(program, versionSuffix)
	if options, isInterpreter := interpreters[language]; isInterpreter {
		return s.runInterpreter(options, arguments, output)
	}
	if command := startedBy(program, arguments); len(command) > 0 {
		return s.run(command, output)
	}
	return s.runUnknown(arguments, output)
}

func (s *search) runUnknown(
	arguments []string,
	output reader,
) (input reader) {
	input = output
	start := slices.IndexFunc(arguments, func(word string) bool {
		return word == "eval" || isShell(word)
	})
	if start >= 0 && s.isScriptFor(arguments[start:]) {
		input = max(input, s.run(arguments[start:], output))
	}
	for _, argument := range arguments {
		s.runFile(argument, output)
	}
	return input
}

func (s *search) isScriptFor(words []string) bool {
	if words[0] == "eval" {
		return true
	}
	options, operands := shellUsage.parse(words[1:])
	if _, isGiven := given(options, "c"); isGiven || len(operands) == 0 {
		return isGiven
	}
	_, isKnown := s.files[operands[0]]
	return isKnown
}

func (s *search) runShell(
	arguments []string,
	output reader,
) (input reader) {
	options, operands := shellUsage.parse(arguments)
	_, isCheck := given(options, "n")
	_, hasScript := given(options, "c")
	_, readsInput := given(options, "s")
	switch {
	case isCheck || hasScript && len(operands) == 0:
		return nobody
	case hasScript:
		return s.read(operands[0], output)
	case readsInput || len(operands) == 0:
		return shell
	}
	return max(output, s.runFile(operands[0], shell))
}

func (s *search) runInterpreter(
	program usage,
	arguments []string,
	output reader,
) (input reader) {
	options, operands := program.parse(arguments)
	if code, isGiven := given(options, program.scriptOptions); isGiven {
		s.runText(code, interpreter)
		return max(output, s.runFile(code, interpreter))
	}
	_, readsInput := given(options, "-")
	if readsInput || len(operands) == 0 || option.MatchString(operands[0]) {
		return interpreter
	}
	return max(output, s.runFile(operands[0], interpreter))
}

func (s *search) runText(text string, by reader) {
	switch by {
	case thisShell, shell:
		s.read(text, nobody)
	case interpreter:
		if source, isText := s.texts[strings.TrimSpace(text)]; isText {
			s.visitSource(source, by)
		}
	}
}

func (s *search) runFile(name string, by reader) (input reader) {
	if source, isKnown := s.files[name]; isKnown {
		return s.visitSource(source, by)
	}
	return nobody
}

func (s *search) textOf(
	parts []syntax.WordPart,
	escapes *regexp.Regexp,
) string {
	var text strings.Builder
	for _, part := range parts {
		switch part := part.(type) {
		case *syntax.Lit:
			text.WriteString(escapes.ReplaceAllString(part.Value, "$1"))
		case *syntax.SglQuoted:
			if part.Dollar {
				text.WriteString(decoded(part.Value))
			} else {
				text.WriteString(part.Value)
			}
		case *syntax.DblQuoted:
			text.WriteString(s.textOf(part.Parts, escapedInQuotes))
		case *syntax.CmdSubst:
			text.WriteString(s.placeholder(part, s.texts))
		case *syntax.ProcSubst:
			text.WriteString(s.placeholder(part, s.files))
		case *syntax.ParamExp:
			text.WriteString(valueOf(part))
		default:
			text.WriteString(unknownText)
		}
	}
	return text.String()
}

func (s *search) placeholder(
	source syntax.Node,
	sources map[string]syntax.Node,
) string {
	name := fmt.Sprintf(placeholderForm, len(s.texts)+len(s.files))
	sources[name] = source
	return name
}

func isShell(word string) bool {
	return slices.Contains(shells, path.Base(word))
}

func holdsInput(word string) bool {
	return strings.Contains(word, inputText)
}

func valueOf(variable *syntax.ParamExp) string {
	if variable.Param.Value == "SHELL" {
		return "sh"
	}
	return unknownText
}
