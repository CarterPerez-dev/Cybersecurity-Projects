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

Two cases are left out. If a stage sets the same name with ENV and later
with ARG, BuildKit passes the ENV on to the stages that build on it. Here
they get the ARG. FROM --reset=env keeps the ARG values of the parent
stage in BuildKit. Here it clears both.

The values are those of a docker build without --build-arg. An ARG that
has no default is empty then. A variable that no line of the file sets is
different: the base image can set it, so its value is unknown. A USER with
such a variable stays the way it is written. In an ADD the variable is left
out. The rest of a source still tells what kind it is, and a checksum that
may be empty is not one to rely on.

${NAME:?} stops the build if the value is missing or empty, so a word with
that in it stays the way it is written. ${NAME?} accepts an empty value,
and --build-arg NAME="$NAME" passes one if the shell does not have the
variable. It therefore counts like $NAME.

TARGETARCH and the variables like it change from build to build. FROM is
therefore resolved once for every Linux platform that Docker has official
images for. If that leads to several stages, the variables come from the
first of them.

A line like ENV A=$A$A doubles a value, so a few dozen of them would fill
the memory. A word that needs more than maxValueLength also stays the way
it is written, and limitedValues stops handing out text before it is put
together. An image name with a tag and a digest stays below that limit.

Thousands of variables in thousands of stages would fill it as well, so a
stage points to the variables it inherits and does not copy them. Each
lookup follows these links for maxStagesBack stages at most.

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
			newPlatformScope(platform),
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
	variables := newScope()
	if len(parents) > 0 && !isReset {
		variables.inherited = b.stages[parents[0]]
	}
	b.stages = append(b.stages, variables)
}

func (b *buildScopes) apply(cmd Command) {
	for _, variable := range cmd.Variables() {
		b.declared[variable.Name] = true
	}
	if len(b.stages) == 0 {
		for _, variables := range b.platforms {
			variables.apply(cmd, nil)
		}
		return
	}
	b.stages[len(b.stages)-1].apply(cmd, b.platforms[0])
}

func (b *buildScopes) user(word string) string {
	if len(b.stages) == 0 {
		return word
	}

	filled, err := b.stages[len(b.stages)-1].expand(word)
	if err != nil {
		return word
	}
	if name, _, _ := strings.Cut(filled.Result, ":"); name != "" {
		return filled.Result
	}
	for variable := range filled.Unmatched {
		if !b.declared[variable] {
			return word
		}
	}
	return ""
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
	inherited *scope
	values    map[string]setting
}

type setting struct {
	value string
	isSet bool
}

func newScope() *scope {
	return &scope{values: make(map[string]setting)}
}

func newPlatformScope(platform string) *scope {
	system, rest, _ := strings.Cut(platform, "/")
	architecture, variant, _ := strings.Cut(rest, "/")

	variables := newScope()
	for _, side := range []string{"TARGET", "BUILD"} {
		variables.set(side+"PLATFORM", platform)
		variables.set(side+"OS", system)
		variables.set(side+"ARCH", architecture)
		variables.set(side+"VARIANT", variant)
	}
	return variables
}

func (s *scope) apply(cmd Command, global *scope) {
	switch cmd.Instruction {
	case "ENV":
		if cmd.isUnset() {
			for _, name := range cmd.Arguments {
				s.values[name] = setting{}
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
		}
	}
}

func (s *scope) set(name, value string) {
	s.values[name] = setting{value: value, isSet: true}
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
	return filled.Result
}

func (s *scope) expand(word string) (shell.ProcessWordResult, error) {
	values := &limitedValues{scope: s, left: maxValueLength - len(word)}
	if values.left < 0 {
		return shell.ProcessWordResult{}, errValueTooLong
	}

	word = mayBeEmpty.ReplaceAllString(word, "$${$1}")
	filled, err := shell.NewLex(parser.DefaultEscapeToken).
		ProcessWordWithMatches(word, values)
	if values.left < 0 {
		return shell.ProcessWordResult{}, errValueTooLong
	}
	return filled, err
}

type limitedValues struct {
	scope *scope
	left  int
}

func (v *limitedValues) Get(name string) (string, bool) {
	value, isSet := v.scope.get(name)
	v.left -= len(value)
	if v.left < 0 {
		return "", isSet
	}
	return value, isSet
}

func (v *limitedValues) Keys() []string {
	var names []string
	for s := v.scope; s != nil; s = s.inherited {
		names = slices.AppendSeq(names, maps.Keys(s.values))
	}
	return names
}
