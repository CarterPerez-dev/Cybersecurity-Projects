/*
©AngelaMos | 2026
programs.go

What a program does with its arguments: run them, or print them

To a shell, sudo in xargs -P 4 sudo make is an argument like the 4. Only the
usage of xargs says which one starts a command. starters has the programs that
run their arguments, with the options that take the next word as their value.

Some of them run a script, or start a shell that reads one. startedBy returns
the sh command that does the same, so shell.go has to know only one of them:

  eval "cd /src; make"      sh -c "cd /src; make"
  source <(curl ...)        sh <(curl ...)
  su app -c "make"          sh -c "make"
  env -S "A=1 bash" -c id   sh -c "env A=1 bash -c id"
  sudo -s, chroot /mnt      sh

The value of an option is the rest of its word, or the next word if nothing is
left. For the o of a shell it is the next word wherever the o stands, as in
bash -oeu pipefail.

xargs makes arguments of its input. inputText stands in their place.
interpreters has the languages that a download can be written in, and the
options that hold a program.

Key exports:
  startedBy, startedByFind - the commands that a program runs
  printedText - what echo and printf write, with escapes like \n decoded

Connects to:
  shell.go - asks what each command of a script starts or prints
*/

package rules

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	inputText   = "_docksec_input_"
	replaceText = "{}"
)

type usage struct {
	valueLetters    string
	nextWordLetters string
	valueNames      string
	scriptOptions   string
	shellOptions    string
	queryOptions    string
	operands        int
	isShell         bool
	mixesOptions    bool
}

var (
	starters = map[string]usage{
		"builtin": {},
		"busybox": {},
		"chroot": {
			valueNames: "groups userspec", operands: 1, isShell: true,
		},
		"command": {queryOptions: "V v"},
		"doas":    {valueLetters: "Cau", shellOptions: "s"},
		"env": {
			valueLetters:  "CSau",
			valueNames:    "argv0 chdir split-string unset",
			scriptOptions: "S split-string",
		},
		"exec":    {valueLetters: "a"},
		"gosu":    {operands: 1},
		"nice":    {valueLetters: "n", valueNames: "adjustment"},
		"nohup":   {},
		"setsid":  {},
		"stdbuf":  {valueLetters: "eio", valueNames: "error input output"},
		"su-exec": {operands: 1},
		"sudo": {
			valueLetters: "CDRTUghprtu",
			valueNames: "chdir chroot close-from command-timeout group host " +
				"other-user prompt role type user",
			shellOptions: "i login s shell",
		},
		"time": {valueLetters: "fo", valueNames: "format output"},
		"timeout": {
			valueLetters: "ks", valueNames: "kill-after signal", operands: 1,
		},
		"xargs": {
			valueLetters: "EILPadns",
			valueNames: "arg-file delimiter max-args max-chars max-procs " +
				"process-slot-var",
		},
	}
	suUsage = usage{
		valueLetters: "Gcgsuw",
		valueNames: "command group session-command shell supp-group user " +
			"whitelist-environment",
		scriptOptions: "c command session-command",
		mixesOptions:  true,
	}
	shellUsage = usage{nextWordLetters: "Oo", valueNames: "init-file rcfile"}

	interpreters = map[string]usage{
		"node": {
			valueLetters: "Cepr", valueNames: "eval print require",
			scriptOptions: "e eval p print",
		},
		"perl":   {valueLetters: "EIMem", scriptOptions: "E e"},
		"php":    {valueLetters: "BEFRcdfrz", scriptOptions: "B E F R f r"},
		"python": {valueLetters: "WXc", scriptOptions: "c m"},
		"ruby":   {valueLetters: "CEIer", scriptOptions: "e"},
	}

	accountPrograms = []string{"adduser", "chsh", "useradd", "usermod"}

	findActions = []string{"-exec", "-execdir", "-ok", "-okdir"}

	option     = regexp.MustCompile(`^[-+].`)
	assignment = regexp.MustCompile(`^\w+=`)
	echoOption = regexp.MustCompile(`^-[Een]+$`)
)

func startedBy(program string, arguments []string) []string {
	switch program {
	case ".", "source":
		return slices.Concat([]string{"sh"}, arguments)
	case "eval":
		return []string{"sh", "-c", strings.Join(arguments, " ")}
	case "trap":
		return slices.Concat([]string{"sh", "-c"}, arguments)
	case "runuser", "su":
		return startedBySu(arguments)
	case "env":
		if script, isSplit := splitByEnv(arguments); isSplit {
			return []string{"sh", "-c", script}
		}
	}

	starter, isStarter := starters[program]
	if !isStarter {
		return nil
	}
	options, operands := starter.parse(arguments)
	if _, isQuery := given(options, starter.queryOptions); isQuery {
		return nil
	}

	command := operands[min(starter.operands, len(operands)):]
	next := slices.IndexFunc(command, isNoAssignment)
	_, startsShell := given(options, starter.shellOptions)
	switch {
	case next < 0 && (startsShell || starter.isShell):
		return []string{"sh"}
	case next < 0:
		return nil
	case program == "xargs":
		return withInput(command, options)
	}
	return command[next:]
}

func startedBySu(arguments []string) []string {
	options, operands := suUsage.parse(arguments)
	if _, namesUser := given(options, "u user"); namesUser {
		return operands
	}
	if script, hasScript := given(options, suUsage.scriptOptions); hasScript {
		return []string{"sh", "-c", script}
	}

	if len(operands) > 0 && operands[0] == "-" {
		operands = operands[1:]
	}
	return slices.Concat([]string{"sh"}, operands[min(1, len(operands)):])
}

func splitByEnv(words []string) (script string, isSplit bool) {
	env := starters["env"]
	options := make(map[string]string)
	for len(words) > 0 && option.MatchString(words[0]) && words[0] != "--" {
		words = env.readOption(words, options)
		text, isGiven := given(options, env.scriptOptions)
		if !isGiven {
			continue
		}
		parts := []string{"env", text}
		for _, word := range words {
			quoted, err := syntax.Quote(word, syntax.LangBash)
			if err != nil {
				quoted = unknownText
			}
			parts = append(parts, quoted)
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

func withInput(command []string, options map[string]string) []string {
	replaced, isGiven := given(options, "I i replace")
	if !isGiven {
		return slices.Concat(command, []string{inputText})
	}

	var words []string
	for _, word := range command {
		words = append(words, strings.ReplaceAll(
			word,
			cmp.Or(replaced, replaceText),
			inputText,
		))
	}
	return words
}

func isNoAssignment(word string) bool {
	return !assignment.MatchString(word)
}

func startedByFind(arguments []string) [][]string {
	var commands [][]string
	start := 0
	for i, word := range arguments {
		switch {
		case start == 0 && slices.Contains(findActions, word):
			start = i + 1
		case start > 0 && (word == ";" || word == "+"):
			commands = append(commands, arguments[start:i])
			start = 0
		}
	}
	return commands
}

func given(
	options map[string]string,
	names string,
) (value string, isGiven bool) {
	for name := range strings.FieldsSeq(names) {
		if value, isGiven = options[name]; isGiven {
			break
		}
	}
	return value, isGiven
}

func (u usage) parse(
	words []string,
) (options map[string]string, operands []string) {
	options = make(map[string]string)
	for len(words) > 0 {
		word := words[0]
		switch {
		case word == "--":
			return options, slices.Concat(operands, words[1:])
		case option.MatchString(word):
			words = u.readOption(words, options)
		case u.mixesOptions:
			operands = append(operands, word)
			words = words[1:]
		case word == "-":
			options[word] = ""
			return options, words[1:]
		default:
			return options, words
		}
	}
	return options, operands
}

func (u usage) readOption(
	words []string,
	options map[string]string,
) (left []string) {
	word, left := words[0], words[1:]
	name, value, takesNextWord := u.split(word)
	if takesNextWord && len(left) > 0 {
		value, left = left[0], left[1:]
	}
	if strings.HasPrefix(word, "--") {
		options[name] = value
		return left
	}
	for _, letter := range name {
		options[string(letter)] = value
	}
	return left
}

func (u usage) split(word string) (name, value string, takesNextWord bool) {
	if long, isLong := strings.CutPrefix(word, "--"); isLong {
		name, value, hasValue := strings.Cut(long, "=")
		takesNextWord = !hasValue &&
			slices.Contains(strings.Fields(u.valueNames), name)
		return name, value, takesNextWord
	}

	letters := word[1:]
	if strings.ContainsAny(letters, u.nextWordLetters) {
		return letters, "", true
	}
	last := strings.IndexAny(letters, u.valueLetters)
	if last < 0 {
		return letters, "", false
	}
	return letters[:last+1], letters[last+1:], last == len(letters)-1
}

func printedText(program string, arguments []string, maxLength int) string {
	if program == "echo" {
		for len(arguments) > 0 && echoOption.MatchString(arguments[0]) {
			arguments = arguments[1:]
		}
		return decoded(strings.Join(arguments, " "))
	}

	if len(arguments) > 0 && arguments[0] == "--" {
		arguments = arguments[1:]
	}
	if len(arguments) == 0 {
		return ""
	}
	format, values := arguments[0], arguments[1:]
	var text strings.Builder
	for text.Len() <= maxLength {
		part, used, err := expand.Format(nil, format, values)
		if err != nil {
			return decoded(format)
		}
		text.WriteString(part)
		values = values[used:]
		if used == 0 || len(values) == 0 {
			break
		}
	}
	return text.String()
}

func decoded(text string) string {
	text, _, _ = expand.Format(nil, text, nil)
	return text
}
