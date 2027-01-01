/*
©AngelaMos | 2026
buildargs.go

ARG and ENV values at every point of a Dockerfile

What a variable is worth depends on the line that uses it:
  - FROM sees the ARG lines above the first stage, and the platform
  - a stage sees its own ARG and ENV lines, the later one if two set the
    same name, and everything the stage it builds on has set
  - ARG NAME without a default fetches the value from above the first
    stage. A stage without that line does not have it

The values are those of a docker build without --build-arg, so an ARG that has
no default is empty. A variable that no line of the file sets is unknown,
because the base image can set it. It stays the way it is written:
${PREFIX}root is only root if PREFIX is empty. BuildKit's lexer has SkipUnsetEnv
for that, but it would keep ${NAME:-default} and an ARG without a value as well,
so an operator behind such a name is moved to a variable that always counts as
empty. A word that needs more than maxValueLength stays the way it is written
too, because a few dozen lines like ENV A=$A$A would fill the memory.

TARGETARCH and the variables like it change from build to build. FROM is
therefore resolved once for every Linux platform that Docker has official
images for. If that leads to several stages, the variables come from the first
of them. Two cases differ from BuildKit: a stage that sets a name with ENV and
later with ARG passes the ARG on, and FROM --reset=env clears the ARG values of
the parent stage as well.

Connects to:
  dockerfile.go - links stages and fills in USER and ADD
*/

package parser

import (
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

const (
	maxValueLength = 512
	maxStagesBack  = 128
	nameDigit      = "0"
)

var (
	platforms = []string{
		"linux/amd64", "linux/arm64", "linux/arm/v7", "linux/arm/v6",
		"linux/arm/v5", "linux/386", "linux/ppc64le", "linux/s390x",
		"linux/riscv64", "linux/mips64le", "linux/loong64",
	}
	mayBeEmpty = regexp.MustCompile(
		`\$\{(\w+)\?(?:[^{}]|\{[^{}]*\})*\}`,
	)
	literalOrOperator = regexp.MustCompile(
		`'[^']*'|\\.|\$\{(\w+):?([-+])`,
	)
	errValueTooLong = errors.New("value too long")
)

type buildScopes struct {
	platforms []*scope
	stages    []*scope
	declared  map[string]bool
}

func newBuildScopes() *buildScopes {
	scopes := &buildScopes{declared: make(map[string]bool)}
	for _, platform := range platforms {
		scopes.platforms = append(
			scopes.platforms,
			newPlatformScope(platform, scopes.declared),
		)
	}
	return scopes
}

func (b *buildScopes) bases(from Command) []string {
	var bases []string
	if len(from.Arguments) > 0 {
		for _, variables := range b.platforms {
			bases = append(bases, variables.fill(from.Arguments[0]))
		}
	}
	return bases
}

func (b *buildScopes) enterStage(parents []int, isReset bool) {
	variables := newScope(b.declared)
	variables.hasBaseImage = true
	if len(parents) > 0 && !isReset {
		variables.inherited = b.stages[parents[0]]
	}
	b.stages = append(b.stages, variables)
}

func (b *buildScopes) apply(cmd Command) {
	if len(b.stages) == 0 {
		for _, variables := range b.platforms {
			variables.apply(cmd, nil)
		}
		return
	}
	b.stages[len(b.stages)-1].apply(cmd, b.platforms[0])
}

func (b *buildScopes) fillIn(words []string) {
	if len(b.stages) == 0 {
		return
	}

	stage := b.stages[len(b.stages)-1]
	for i, word := range words {
		words[i] = stage.fill(word)
	}
}

type scope struct {
	inherited    *scope
	values       map[string]setting
	declared     map[string]bool
	hasBaseImage bool
}

type setting struct {
	value string
	isSet bool
}

func newScope(declared map[string]bool) *scope {
	return &scope{values: make(map[string]setting), declared: declared}
}

func newPlatformScope(platform string, declared map[string]bool) *scope {
	system, rest, _ := strings.Cut(platform, "/")
	architecture, variant, _ := strings.Cut(rest, "/")

	variables := newScope(declared)
	for _, side := range []string{"TARGET", "BUILD"} {
		for name, value := range map[string]string{
			"PLATFORM": platform,
			"OS":       system,
			"ARCH":     architecture,
			"VARIANT":  variant,
		} {
			variables.values[side+name] = setting{value: value, isSet: true}
		}
	}
	return variables
}

func (s *scope) apply(cmd Command, global *scope) {
	switch cmd.Instruction {
	case "ENV":
		if cmd.isUnset() {
			for _, name := range cmd.Arguments {
				s.values[name] = setting{}
				s.declared[name] = true
			}
			return
		}

		var values []string
		for i := 1; i < len(cmd.Arguments); i += envEntrySize {
			values = append(values, s.fill(cmd.Arguments[i]))
		}
		for i, value := range values {
			s.set(cmd.Arguments[i*envEntrySize], value)
		}
	case "ARG":
		for _, argument := range cmd.Arguments {
			name, value, hasDefault := strings.Cut(argument, "=")
			if hasDefault {
				s.set(name, s.fill(value))
			} else if value, isSet := global.get(name); isSet {
				s.set(name, value)
			}
			s.declared[name] = true
		}
	}
}

func (s *scope) set(name, value string) {
	s.values[name] = setting{value: value, isSet: true}
	s.declared[name] = true
}

func (s *scope) get(name string) (string, bool) {
	for range maxStagesBack {
		if s == nil {
			break
		}
		if found, isKnown := s.values[name]; isKnown {
			return found.value, found.isSet
		}
		s = s.inherited
	}
	return "", false
}

func (s *scope) fill(word string) string {
	filled, err := s.expand(word)
	if err != nil {
		return strings.Trim(word, `"'`)
	}
	return filled
}

func (s *scope) expand(word string) (string, error) {
	values := &limitedValues{scope: s, left: maxValueLength - len(word)}
	if values.left < 0 {
		return "", errValueTooLong
	}

	word = mayBeEmpty.ReplaceAllString(word, "$${$1}")
	values.empty = unusedName(word)
	word = literalOrOperator.ReplaceAllStringFunc(word, values.moveOperator)
	lexer := shell.NewLex(parser.DefaultEscapeToken)
	lexer.SkipUnsetEnv = s.hasBaseImage
	filled, _, err := lexer.ProcessWord(word, values)
	if values.left < 0 {
		return "", errValueTooLong
	}
	return filled, err
}

func unusedName(word string) string {
	name := nameDigit
	for strings.Contains(word, name) {
		name += nameDigit
	}
	return name
}

type limitedValues struct {
	scope *scope
	empty string
	left  int
}

func (v *limitedValues) moveOperator(text string) string {
	match := literalOrOperator.FindStringSubmatch(text)
	name, operator := match[1], match[2]
	_, isSet := v.scope.get(name)
	isUnknownSwitch := operator == "+" && !v.scope.declared[name]
	if name == "" || isSet || isUnknownSwitch {
		return text
	}
	return "${" + v.empty + ":" + operator
}

func (v *limitedValues) Get(name string) (string, bool) {
	if name == v.empty {
		return "", true
	}
	value, isSet := v.scope.get(name)
	isKnown := isSet || v.scope.declared[name]
	v.left -= len(value)
	if v.left < 0 {
		return "", isKnown
	}
	return value, isKnown
}

func (v *limitedValues) Keys() []string {
	var names []string
	for s := v.scope; s != nil; s = s.inherited {
		names = slices.AppendSeq(names, maps.Keys(s.values))
	}
	return names
}
