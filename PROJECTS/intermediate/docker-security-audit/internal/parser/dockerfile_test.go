/*
©AngelaMos | 2026
dockerfile_test.go

Tests: Dockerfile structure as BuildKit resolves it

Expected bases, parents, users, and scripts were checked against
dockerfile2llb, the converter docker build uses, without build arguments.
Where that build stops because a value is missing, an empty one was passed. A
user whose variable stays in place and an empty base are docksec's own
answers, not BuildKit's. So are the scripts of the exec form, and of a heredoc
that names its program.

Tests:
  TestDockerfileAST_Stages - names, resolved bases, and parent stages
  TestDockerfileAST_PlatformStages - stages chosen by the platform
  TestDockerfileAST_EffectiveCommands - what the final image runs with
  TestDockerfileAST_UserVariables - ARG and ENV values a stage can see
  TestDockerfileAST_ValuesStayShort - a few lines cannot fill the memory
  TestDockerfileAST_StagesShareVariables - neither can thousands of stages
  TestDockerfileAST_LookupsEnd - a long chain of stages is not followed to
its start
  TestCommand_Variables - every ENV and ARG entry
  TestCommand_Heredocs - bodies are kept with their instruction
  TestCommand_Script - what the shell of a RUN gets to read

Connects to:
  dockerfile.go, buildargs.go - under test
*/

package parser

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseDockerfile(t *testing.T, lines ...string) *DockerfileAST {
	t.Helper()

	ast, err := ParseDockerfileReader(
		"Dockerfile",
		strings.NewReader(strings.Join(lines, "\n")),
	)
	require.NoError(t, err)
	return ast
}

func TestDockerfileAST_Stages(t *testing.T) {
	ast := parseDockerfile(
		t,
		"ARG TAG=20",
		`ARG BASE="node:${TAG}" EXTRA`,
		"FROM $BASE AS Deps",
		"RUN npm ci",
		"FROM deps AS build",
		"FROM scratch",
		"COPY --from=build /app /app",
		"FROM ${EXTRA}",
		"FROM ${TARGETARCH}/alpine:3.22",
	)

	want := []Stage{
		{Name: "deps", Base: "node:20", StartLine: 3, EndLine: 4},
		{
			Name: "build", Base: "deps", Parents: []int{0},
			StartLine: 5, EndLine: 5,
		},
		{Base: "scratch", StartLine: 6, EndLine: 7},
		{Base: "", StartLine: 8, EndLine: 8},
		{Base: "amd64/alpine:3.22", StartLine: 9, EndLine: 9},
	}
	require.Len(t, ast.Stages, len(want))
	for i, stage := range ast.Stages {
		stage.Commands = nil
		assert.Equal(t, want[i], stage)
	}
}

func TestDockerfileAST_PlatformStages(t *testing.T) {
	const (
		amd64 = iota
		arm64
		armv7
		debug
	)

	for _, tc := range []struct {
		argument, from string
		want           []int
	}{
		{"", "base-$TARGETARCH", []int{amd64, arm64}},
		{"", "base-${BUILDARCH}", []int{amd64, arm64}},
		{
			"",
			"base-${TARGETARCH}${TARGETVARIANT}",
			[]int{amd64, arm64, armv7},
		},
		{"", "base-${TARGETPLATFORM#linux/}", []int{amd64, arm64}},
		{"", "base-${TARGETARCH/amd64/debug}", []int{debug, arm64}},
		{"", "base-${TARGETVARIANT:-debug}", []int{debug}},
		{"", "base-${TARGETOS/linux/debug}", []int{debug}},
		{"", "base-debug", []int{debug}},
		{"", "base-", nil},
		{"ARG TARGETARCH", "base-${TARGETARCH}", []int{amd64, arm64}},
		{"ARG TARGETARCH=arm64", "base-${TARGETARCH}", []int{arm64}},
		{"ARG BASE=base-${TARGETARCH}", "${BASE}", []int{amd64, arm64}},
	} {
		ast := parseDockerfile(
			t,
			tc.argument,
			"FROM alpine:3.22 AS base-amd64",
			"FROM alpine:3.22 AS base-arm64",
			"FROM alpine:3.22 AS base-armv7",
			"FROM alpine:3.22 AS base-debug",
			"FROM "+tc.from,
		)
		assert.Equal(
			t,
			tc.want,
			ast.FinalStage().Parents,
			"%s %s",
			tc.argument,
			tc.from,
		)
	}
}

func TestDockerfileAST_EffectiveCommands(t *testing.T) {
	arguments := func(commands []*Command) [][]string {
		var values [][]string
		for _, cmd := range commands {
			if cmd == nil {
				values = append(values, nil)
				continue
			}
			values = append(values, cmd.Arguments)
		}
		return values
	}

	chain := parseDockerfile(
		t,
		"FROM alpine:3.20 AS base",
		"USER one",
		"USER two",
		"HEALTHCHECK CMD true",
		"FROM --reset=label,healthcheck base AS middle",
		"FROM middle",
	)
	for instruction, want := range map[string][][]string{
		"USER":        {{"two"}},
		"HEALTHCHECK": {nil},
		"CMD":         {nil},
	} {
		assert.Equal(
			t,
			want,
			arguments(chain.EffectiveCommands(instruction)),
			instruction,
		)
	}

	platforms := parseDockerfile(
		t,
		"FROM alpine:3.20 AS os",
		"USER shared",
		"FROM os AS base-amd64",
		"USER one",
		"FROM os AS base-arm64",
		"FROM os AS base-ppc64le",
		"FROM alpine:3.20 AS base-s390x",
		"FROM base-${TARGETARCH}",
	)
	assert.ElementsMatch(
		t,
		[][]string{{"one"}, nil, {"shared"}},
		arguments(platforms.EffectiveCommands("USER")),
	)

	assert.Empty(t, parseDockerfile(t, "ARG A").EffectiveCommands("USER"))
}

func TestDockerfileAST_UserVariables(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		lines      []string
	}{
		{"no variable", "app", []string{"USER app"}},
		{"argument", "root", []string{"ARG U=root", "USER ${U}"}},
		{"variable", "root", []string{"ENV U=root", "USER $U"}},
		{"both parts", "0:0", []string{"ARG I=0 G=0", "USER ${I}:${G}"}},
		{"quotes", "root", []string{`ARG U="root"`, `USER "$U"`}},
		{"literal dollar", "$X", []string{"ARG U='$X'", "USER $U"}},
		{"suffix", "root", []string{"ARG U=root-x", "USER ${U%-x}"}},
		{"later argument", "app", []string{
			"ENV U=root", "ARG U=app", "USER $U",
		}},
		{"later variable", "root", []string{
			"ARG U=app", "ENV U=root", "USER $U",
		}},
		{"variable, then argument without default", "root", []string{
			"ENV U=root", "ARG U", "USER $U",
		}},
		{"argument from the same line", "root", []string{
			"ARG A=root B=$A", "USER $B",
		}},
		{"variable from an earlier line", "one", []string{
			"ENV A=one", "ENV A=two B=$A", "USER $B",
		}},
		{"inline default", "root", []string{"USER ${U:-root}"}},
		{"inline default of an empty argument", "root", []string{
			"ARG U=", "USER ${U:-root}",
		}},
		{"platform", "amd64", []string{"ARG TARGETARCH", "USER $TARGETARCH"}},

		{"argument without default", "", []string{"ARG U", "USER $U"}},
		{"argument of the whole file", "", []string{"USER $GLOBAL"}},
		{"declared argument of the whole file", "root", []string{
			"ARG GLOBAL", "USER $GLOBAL",
		}},
		{"unset variable", "", []string{
			"ENV U=app", "ENV --unset U", "USER $U",
		}},
		{"variable of another stage", "", []string{
			"ENV U=app", "FROM alpine:3.22", "USER $U",
		}},
		{"variable of the parent stage", "root", []string{
			"ENV U=root", "FROM first", "USER $U",
		}},
		{"variable of a stage with the same parent", "", []string{
			"FROM first", "ENV U=root", "FROM first", "USER $U",
		}},
		{"unset variable of the parent stage", "", []string{
			"ENV U=root", "FROM first AS second", "ENV --unset U",
			"FROM second", "USER $U",
		}},
		{"variable unset in a stage with the same parent", "root", []string{
			"ENV U=root", "FROM first", "ENV --unset U",
			"FROM first", "USER $U",
		}},
		{"argument of the parent stage", "root", []string{
			"ARG U=root", "FROM first", "USER $U",
		}},
		{"variables reset", "", []string{
			"ENV U=root", "FROM --reset=env first", "USER $U",
		}},

		{"unknown variable", "${NB_UID}", []string{"USER ${NB_UID}"}},
		{"unknown variable that has to be set", "${NB_UID}", []string{
			"USER ${NB_UID?}",
		}},
		{"unknown value of a variable", "${NB_UID}", []string{
			"ENV U=${NB_UID}", "USER $U",
		}},
		{"unknown part of an argument", "${PREFIX}root", []string{
			"ARG U=${PREFIX}root", "USER $U",
		}},
		{"variable made of its own value", "$U-x", []string{
			"ENV U=$U-x", "USER $U",
		}},
		{"argument without default from the same line", "", []string{
			"ARG A B=$A", "USER $B",
		}},
		{"unknown user of a known group", "$NB_UID:0", []string{
			"USER $NB_UID:0",
		}},
		{"known user of an unknown group", "root:${GID}", []string{
			"USER root:${GID}",
		}},
		{"unknown start of a name", "${PREFIX}root", []string{
			"USER ${PREFIX}root",
		}},
		{"unknown end of a name", "root$SUFFIX", []string{
			"USER root$SUFFIX",
		}},
		{"unknown part next to a known one", "${PREFIX}root", []string{
			"ARG U=root", "USER ${PREFIX}$U",
		}},
		{"unknown variable without its end", "${PREFIX%-}root", []string{
			"USER ${PREFIX%-}root",
		}},
		{"unknown switch", "app${DEBUG:+root}", []string{
			"USER app${DEBUG:+root}",
		}},
		{"unknown variable in a default", "$OTHER", []string{
			"ARG U", "USER ${U:-$OTHER}",
		}},
		{"variable that the stage unset", "root", []string{
			"ENV --unset PREFIX", "USER ${PREFIX}root",
		}},
		{"unknown variable in a default nobody needs", "root", []string{
			"ARG U=root", "USER ${U:-$OTHER}",
		}},
		{"unknown variable with an empty default", "root", []string{
			"USER ${PREFIX:-}root",
		}},
		{"unknown variable in braces in a default", "${OTHER}-x", []string{
			"ARG U", "USER ${U:-${OTHER}-x}",
		}},
		{"unknown braces in a default nobody needs", "root", []string{
			"ARG U=root", "USER ${U:-${OTHER}}",
		}},
		{
			"unknown braces in a default of an unknown variable", "${B}-x",
			[]string{`USER "${A:-${B}}-x"`},
		},
		{"unknown variable in another switch", "app${A:+${B}}", []string{
			"USER app${A:+${B}}",
		}},
		{"unknown variable between quotes in quotes", "'$X'", []string{
			`USER "'$X'"`,
		}},
		{"default without a colon", "app", []string{
			"ARG U", "USER ${U-app}",
		}},
		{"default without a colon of an empty argument", "", []string{
			"ARG U=", "USER ${U-app}",
		}},
		{"switch without a colon", "app", []string{
			"ARG U", "USER app${U+root}",
		}},
		{"switch without a colon of an empty argument", "approot", []string{
			"ARG U=", "USER app${U+root}",
		}},
		{"dollar that starts no variable", "$X", []string{`USER \$X`}},
		{"variable named 0", "app", []string{"ENV 0=app", "USER $0"}},
		{"unknown variable named 0", "$0", []string{"USER $0"}},
		{"unknown variable named 0 with a default", "app", []string{
			"USER ${0:-app}",
		}},
		{"default in a file with a variable named 0", "app", []string{
			"ENV 0=root", "USER ${U:-app}",
		}},
		{"default next to a variable named 0", "x-app", []string{
			"ENV 0=app", "USER ${U:-x-}$0",
		}},
		{"default that is made of zeros", "1000", []string{
			"ENV 0=root 00=root 000=root", "USER ${U:-1000}",
		}},

		{"required argument", "${U:?}", []string{"ARG U", "USER ${U:?}"}},
		{"required argument in a variable", "x-${U:?}", []string{
			"ARG U", `ENV V="x-${U:?}"`, "USER $V",
		}},
		{"required argument in an argument", "x-${U:?}", []string{
			"ARG U", "ARG V=x-${U:?}", "USER $V",
		}},
		{"argument that has to be set", "", []string{"ARG U", "USER ${U?}"}},
		{"argument that has to be set, with a message", "", []string{
			"ARG U", "USER ${U?pass --build-arg U=${GLOBAL}, not $GLOBAL}",
		}},
		{"argument that has to be set in a default", "", []string{
			"ARG U V", "USER ${U:-${V?}}",
		}},
		{"argument that has to be set, and is", "app", []string{
			"ARG U=app", "USER ${U?}",
		}},
	} {
		lines := []string{"ARG GLOBAL=root", "FROM alpine:3.22 AS first"}
		ast := parseDockerfile(t, slices.Concat(lines, tc.lines)...)

		users := ast.GetInstructions("USER")
		if assert.Len(t, users, 1, tc.name) {
			assert.Equal(t, []string{tc.want}, users[0].Arguments, tc.name)
		}
	}
}

func TestDockerfileAST_ValuesStayShort(t *testing.T) {
	const doublings = 20
	for _, instruction := range []string{"ARG", "ENV"} {
		lines := []string{"FROM alpine:3.22", instruction + " A=0123456789"}
		for range doublings {
			lines = append(lines, instruction+" A=$A$A")
		}
		if instruction == "ARG" {
			lines = append(lines[1:], lines[0])
		}

		ast := parseDockerfile(t, append(lines, "USER app$A")...)
		user := ast.GetInstructions("USER")[0].Arguments[0]
		assert.LessOrEqual(t, len(user), maxValueLength, instruction)
	}

	half := strings.Repeat("a", maxValueLength/2)
	ast := parseDockerfile(t, "FROM alpine:3.22", "ENV A="+half, "USER $A$A")
	assert.Equal(t, "$A$A", ast.GetInstructions("USER")[0].Arguments[0])

	variables := newScope(make(map[string]bool))
	variables.set("A", "12345")
	values := &limitedValues{scope: variables, left: 12}
	for _, want := range []string{"12345", "12345", "", ""} {
		value, isSet := values.Get("A")
		assert.Equal(t, want, value)
		assert.True(t, isSet)
	}
}

func TestDockerfileAST_StagesShareVariables(t *testing.T) {
	const (
		manyVariables = 2000
		manyStages    = 1000
		tolerance     = 1.5
	)
	allocated := func(variables, stages int) float64 {
		lines := []string{"FROM alpine:3.22 AS last"}
		for i := range variables {
			lines = append(lines, fmt.Sprintf("ENV A%d=1", i))
		}
		for range stages {
			lines = append(lines, "FROM last AS last")
		}

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		parseDockerfile(t, lines...)
		runtime.ReadMemStats(&after)
		return float64(after.TotalAlloc - before.TotalAlloc)
	}

	apart := allocated(manyVariables, 0) + allocated(0, manyStages)
	together := allocated(manyVariables, manyStages)
	assert.Less(t, together, tolerance*apart)
}

func TestDockerfileAST_LookupsEnd(t *testing.T) {
	for stages, want := range map[int]string{
		maxStagesBack - 1: "app",
		maxStagesBack:     "",
	} {
		lines := []string{"FROM alpine:3.22 AS last", "ENV A=app"}
		for range stages {
			lines = append(lines, "FROM last AS last")
		}

		ast := parseDockerfile(t, append(lines, "USER $A")...)
		user := ast.GetInstructions("USER")[0].Arguments[0]
		assert.Equal(t, want, user, "%d stages back", stages)
	}
}

func TestCommand_Variables(t *testing.T) {
	for line, want := range map[string][]Variable{
		"ENV A=1":            {{"A", "1"}},
		"ENV A some words":   {{"A", "some words"}},
		`ENV A=1 B="2 3" C=`: {{"A", "1"}, {"B", "2 3"}, {"C", ""}},
		"ENV --unset A B C":  nil,
		"ARG A":              {{"A", ""}},
		"ARG A=1 B='2' C":    {{"A", "1"}, {"B", "2"}, {"C", ""}},
		"LABEL A=1":          nil,
	} {
		ast := parseDockerfile(t, "FROM scratch", line)
		assert.Equal(t, want, ast.Commands[1].Variables(), line)
	}
}

func TestCommand_Heredocs(t *testing.T) {
	ast := parseDockerfile(
		t,
		"FROM scratch",
		"COPY <<ONE <<TWO /etc/",
		"first",
		"ONE",
		"second",
		"TWO",
		"USER app",
	)

	require.Len(t, ast.Commands, 3)
	assert.Equal(t, []string{"first\n", "second\n"}, ast.Commands[1].Heredocs)
	assert.Equal(t, "USER", ast.Commands[2].Instruction)
}

func TestCommand_Script(t *testing.T) {
	for _, tc := range []struct{ name, step, want string }{
		{"one line", "RUN a && b", "a && b"},
		{"several lines", "RUN a && \\\n  b", "a &&   b"},
		{"option of the instruction", "RUN --network=none a", "a"},
		{"exec form", `RUN ["sh", "-c", "it's; b"]`, `'sh' '-c' 'it'\''s; b'`},
		{"exec form of one word", `RUN ["a b"]`, "'a b'"},
		{"heredoc", "RUN <<EOF\na\nb\nEOF", "a\nb\n"},
		{"heredoc behind an option", "RUN --mount=type=ssh <<EOF\na\nEOF", "a\n"},
		{"heredoc behind a broken option", "RUN --mount=${ <<EOF", "<<EOF"},
		{"heredoc with quotes", "RUN << 'E F'\na $B\nE F", "a $B\n"},
		{"heredoc with tabs", "RUN <<-EOF\n\ta\n\tEOF", "a\n"},
		{
			"heredoc that names its program",
			"RUN <<EOF\n#!/bin/bash -e\na\nEOF",
			"<<EOF /bin/bash -e\n#!/bin/bash -e\na\nEOF",
		},
		{
			"heredoc with tabs that names its program",
			"RUN <<-EOF\n\t#!/bin/bash\n\ta\n\tEOF",
			"<<-EOF /bin/bash\n\t#!/bin/bash\n\ta\nEOF",
		},
		{"#! behind a tab", "RUN <<EOF\n\t#!a\nb\nEOF", "\t#!a\nb\n"},
		{"#! in the second line", "RUN <<EOF\n\n#!a\nEOF", "\n#!a\n"},
		{"heredoc behind a command", "RUN a <<EOF\nb\nEOF", "a <<EOF\nb\nEOF"},
		{"heredoc in front of it", "RUN <<EOF a\nb\nEOF", "<<EOF a\nb\nEOF"},
		{
			"two heredocs",
			"RUN a <<ONE && b <<TWO\n1\nONE\n2\nTWO",
			"a <<ONE && b <<TWO\n1\nONE\n2\nTWO",
		},
		{"another instruction", "CMD a", ""},
	} {
		ast := parseDockerfile(t, "FROM scratch", tc.step)
		assert.Equal(t, tc.want, ast.Commands[1].Script, tc.name)
	}
}
