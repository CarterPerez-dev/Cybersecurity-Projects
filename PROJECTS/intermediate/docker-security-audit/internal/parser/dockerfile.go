/*
CarterPerez-dev | 2026
dockerfile.go

Dockerfile parser that builds a structured AST with stage and command info

Wraps the Moby buildkit parser to add stage tracking, per-stage
instruction slicing, and multi-stage build awareness. DockerfileAST
exposes query methods (GetInstructions, EffectiveCommands, FinalStage)
so callers can scan specific instruction types without traversing
the raw AST.

A stage's Base is the reference a build without --build-arg uses, and
Parents are the earlier stages it builds on. There are several if the
platform decides, as in FROM base-${TARGETARCH}. EffectiveCommands
follows those links, because an image inherits USER and HEALTHCHECK from
the stage it starts from unless FROM --reset clears them. It returns one
command for each stage the search ends in, and nil for a platform whose
image does not have the instruction.

The arguments of USER and ADD come without quotes and with their variables
filled in. The Script of a RUN is what the build gives to the shell, with its
heredocs. If the text begins with #!, the Script names that program. The exec
form has no shell, so its Script has every argument in quotes.

Key exports:
  DockerfileAST - parsed Dockerfile with Stages and Commands
  ParseDockerfile, ParseDockerfileReader - parse from path or io.Reader
  Stage, Command, Variable - typed stage, instruction, and ENV/ARG entry

Connects to:
  buildargs.go - values of ARG and ENV variables
  analyzer/dockerfile.go - runs its checks against the AST
*/

package parser

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/parser"
)

const (
	noStage      = -1
	envEntrySize = 3
	resetAll     = "all"
)

type DockerfileAST struct {
	Path     string
	Root     *parser.Node
	Stages   []Stage
	Commands []Command
}

type Stage struct {
	Name      string
	Base      string
	Parents   []int
	StartLine int
	EndLine   int
	Commands  []Command
}

type Command struct {
	Instruction string
	Flags       []string
	Arguments   []string
	Heredocs    []string
	Script      string
	Original    string
	StartLine   int
	EndLine     int
	Stage       int
}

type Variable struct {
	Name  string
	Value string
}

func ParseDockerfile(path string) (*DockerfileAST, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	return ParseDockerfileReader(path, file)
}

func ParseDockerfileReader(path string, r io.Reader) (*DockerfileAST, error) {
	result, err := parser.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("parsing dockerfile: %w", err)
	}

	ast := &DockerfileAST{
		Path: path,
		Root: result.AST,
	}

	ast.extractStructure()

	return ast, nil
}

func (d *DockerfileAST) extractStructure() {
	scopes := newBuildScopes()
	stageNames := make(map[string]int)

	for _, node := range d.Root.Children {
		cmd := newCommand(node)

		switch cmd.Instruction {
		case "FROM":
			stage := newStage(cmd, scopes.bases(cmd), stageNames)
			scopes.enterStage(stage.Parents, cmd.resets("ENV"))
			if stage.Name != "" {
				stageNames[stage.Name] = len(d.Stages)
			}
			d.Stages = append(d.Stages, stage)
		case "USER", "ADD":
			scopes.fillIn(cmd.Flags)
			scopes.fillIn(cmd.Arguments)
		default:
			scopes.apply(cmd)
		}

		cmd.Stage = len(d.Stages) - 1
		d.Commands = append(d.Commands, cmd)

		if cmd.Stage != noStage {
			stage := &d.Stages[cmd.Stage]
			stage.Commands = append(stage.Commands, cmd)
			stage.EndLine = cmd.EndLine
		}
	}
}

func newCommand(node *parser.Node) Command {
	cmd := Command{
		Instruction: strings.ToUpper(node.Value),
		Flags:       slices.Clone(node.Flags),
		Original:    node.Original,
		StartLine:   node.StartLine,
		EndLine:     node.EndLine,
	}

	for n := node.Next; n != nil; n = n.Next {
		cmd.Arguments = append(cmd.Arguments, n.Value)
	}
	for _, heredoc := range node.Heredocs {
		cmd.Heredocs = append(cmd.Heredocs, heredoc.Content)
	}
	if cmd.Instruction == "RUN" {
		cmd.Script = runScript(cmd.Arguments, node)
	}

	return cmd
}

func runScript(arguments []string, node *parser.Node) string {
	if node.Attributes["json"] {
		return quoteWords(arguments)
	}

	line := strings.Join(arguments, " ")
	if len(node.Heredocs) > 0 && parser.MustParseHeredoc(line) != nil {
		text := node.Heredocs[0].Content
		if node.Heredocs[0].Chomp {
			text = parser.ChompHeredocContent(text)
		}
		firstLine, _, _ := strings.Cut(text, "\n")
		program, isNamed := strings.CutPrefix(firstLine, "#!")
		if !isNamed {
			return text
		}
		line += " " + program
	}

	var script strings.Builder
	script.WriteString(line)
	for _, heredoc := range node.Heredocs {
		script.WriteString("\n" + heredoc.Content + heredoc.Name)
	}
	return script.String()
}

func quoteWords(words []string) string {
	var quoted []string
	for _, word := range words {
		word = strings.ReplaceAll(word, "'", `'\''`)
		quoted = append(quoted, "'"+word+"'")
	}
	return strings.Join(quoted, " ")
}

func newStage(
	from Command,
	bases []string,
	stageNames map[string]int,
) Stage {
	stage := Stage{StartLine: from.StartLine}

	for i, base := range bases {
		if i == 0 {
			stage.Base = base
		}
		parent, isStage := stageNames[base]
		if isStage && !slices.Contains(stage.Parents, parent) {
			stage.Parents = append(stage.Parents, parent)
		}
	}
	if len(from.Arguments) == 3 &&
		strings.EqualFold(from.Arguments[1], "AS") {
		stage.Name = strings.ToLower(from.Arguments[2])
	}

	return stage
}

func (c Command) Variables() []Variable {
	var variables []Variable

	switch c.Instruction {
	case "ENV":
		if c.isUnset() {
			return nil
		}
		for i := 0; i+1 < len(c.Arguments); i += envEntrySize {
			variables = append(variables, Variable{
				Name:  c.Arguments[i],
				Value: strings.Trim(c.Arguments[i+1], `"'`),
			})
		}
	case "ARG":
		for _, argument := range c.Arguments {
			name, value, _ := strings.Cut(argument, "=")
			variables = append(variables, Variable{
				Name:  name,
				Value: strings.Trim(value, `"'`),
			})
		}
	}

	return variables
}

func (c Command) isUnset() bool {
	return slices.ContainsFunc(c.Flags, func(flag string) bool {
		name, value, _ := strings.Cut(flag, "=")
		return name == "--unset" && !strings.EqualFold(value, "false")
	})
}

func (c Command) resets(instruction string) bool {
	for _, flag := range c.Flags {
		fields, isReset := strings.CutPrefix(flag, "--reset=")
		if !isReset {
			continue
		}
		for field := range strings.SplitSeq(fields, ",") {
			if field == resetAll || strings.EqualFold(field, instruction) {
				return true
			}
		}
	}
	return false
}

func (d *DockerfileAST) GetInstructions(instruction string) []Command {
	instruction = strings.ToUpper(instruction)
	var result []Command
	for _, cmd := range d.Commands {
		if cmd.Instruction == instruction {
			result = append(result, cmd)
		}
	}
	return result
}

func (d *DockerfileAST) EffectiveCommands(instruction string) []*Command {
	var effective []*Command
	isInherited := make([]bool, len(d.Stages))

	for i := range slices.Backward(d.Stages) {
		if i < len(d.Stages)-1 && !isInherited[i] {
			continue
		}

		stage := &d.Stages[i]
		cmd := stage.last(instruction)
		if cmd != nil || len(stage.Parents) == 0 ||
			stage.Commands[0].resets(instruction) {
			effective = append(effective, cmd)
			continue
		}
		for _, parent := range stage.Parents {
			isInherited[parent] = true
		}
	}
	return effective
}

func (s *Stage) last(instruction string) *Command {
	for i := range slices.Backward(s.Commands) {
		if strings.EqualFold(s.Commands[i].Instruction, instruction) {
			return &s.Commands[i]
		}
	}
	return nil
}

func (d *DockerfileAST) FinalStage() *Stage {
	if len(d.Stages) == 0 {
		return nil
	}
	return &d.Stages[len(d.Stages)-1]
}
