/*
©AngelaMos | 2026
dockerfile.go

DockerfileAnalyzer scans Dockerfile instructions for CIS Section 4
violations

Parses the Dockerfile into build stages and checks for: missing USER
instruction, missing or disabled HEALTHCHECK, ADD vs COPY usage,
hardcoded secrets in ENV/ARG/RUN/LABEL and in files written by COPY/ADD
heredocs, implicit or explicit :latest tags, downloads piped to a shell,
and sudo in RUN instructions. USER and HEALTHCHECK are judged for the
final image, including what it inherits from the stages it builds on. A
root USER that a later one replaces does not break the CIS control.

A secret does not have to be in the file. An ARG without a value asks for
one in the build command, and from there it ends up in the history of the
image. An empty ENV asks for nothing.

ADD is right for the two things COPY cannot do: unpack a local archive,
and download a file or a Git repository whose checksum it verifies. For a
repository that is a commit, which its URL can name as well. A web address
is a repository only if its path ends in .git. BuildKit downloads any
other one as a file, and what follows the path verifies nothing. The short
form for SSH, user@host:path, is always a repository.

BuildKit verifies nothing if the checksum is empty, which a build argument
without a default makes it. Any other text that is no checksum stops the
build. The value of ${SUM:?} is not known here, but the build requires one,
so there will be something to compare with. No other variable that the
parser leaves in place guarantees that. The same rule applies to a checksum
in a Git URL, although BuildKit refuses an empty one there.

Of a commit BuildKit compares only the digits it gets, and whoever can
change the repository can also make a commit that starts with a few given
ones. So a commit has to be complete. In a URL, checksum and commit are the
same option. BuildKit takes either if both are there, so the two together
are no commit.

Key exports:
  DockerfileAnalyzer - implements Analyzer for Dockerfiles
  NewDockerfileAnalyzer - constructor taking file path

Connects to:
  analyzer.go - implements Analyzer interface, uses CategoryDockerfile
  parser/dockerfile.go - stages, instructions, and ENV/ARG entries
  rules/secrets.go - DetectSecrets, IsSensitiveEnvName,
IsHighEntropyString
  rules/downloads.go - RunsDownload
  benchmark/controls.go - fetches CIS Section 4 controls by ID
  config/constants.go - reads MinSecretLength and MinEntropyForSecret
  finding.go - creates findings with line-accurate locations
*/

package analyzer

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/distribution/reference"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/parser"
	"github.com/CarterPerez-dev/docksec/internal/rules"
)

const (
	scratchImage = "scratch"
	latestTag    = "latest"
	noUnpacking  = "--unpack=false"
	checksumFlag = "--checksum="
	sshAddress   = `[a-zA-Z0-9_-]+@[a-zA-Z0-9.-]+:`
	pinImages    = "Pin images to specific versions or digests (e.g., alpine:3.22 or alpine@sha256:...)."
)

var (
	errNoStages = errors.New(
		"no FROM instruction found; a file is only read as a compose file " +
			"if its name ends in .yml, .yaml, or .json",
	)

	remoteSource = regexp.MustCompile(
		`^(?:(?i:https?|git|ssh)://|` + sshAddress + `)`,
	)
	gitRepository = regexp.MustCompile(
		`^(?:(?i:https?)://[^/]+/.*\.git$|(?i:git|ssh)://|` +
			sshAddress + `)`,
	)
	fullCommit       = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	requiredVariable = regexp.MustCompile(`^\$\{\w+:\?.*\}$`)
	tarArchive       = regexp.MustCompile(
		`(?i)\.(?:tar(?:\.(?:gz|bz2|xz|zst))?|t(?:gz|bz2|xz|zst))$`,
	)
)

type DockerfileAnalyzer struct {
	path string
}

func NewDockerfileAnalyzer(path string) *DockerfileAnalyzer {
	return &DockerfileAnalyzer{path: path}
}

func (a *DockerfileAnalyzer) Name() string {
	return "dockerfile:" + a.path
}

func (a *DockerfileAnalyzer) Controls() []string {
	return []string{"4.1", "4.6", "4.9", "4.10"}
}

func (a *DockerfileAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	ast, err := parser.ParseDockerfile(a.path)
	if err != nil {
		return nil, err
	}
	if len(ast.Stages) == 0 {
		return nil, errNoStages
	}

	target := finding.Target{
		Type: finding.TargetDockerfile,
		Name: a.path,
	}

	var findings finding.Collection

	findings = append(findings, a.checkUserInstruction(target, ast)...)
	findings = append(findings, a.checkHealthcheck(target, ast)...)
	findings = append(findings, a.checkAddInstruction(target, ast)...)
	findings = append(findings, a.checkSecrets(target, ast)...)
	findings = append(findings, a.checkLatestTag(target, ast)...)
	findings = append(findings, a.checkCurlPipe(target, ast)...)
	findings = append(findings, a.checkSudo(target, ast)...)

	return findings, nil
}

func (a *DockerfileAnalyzer) checkUserInstruction(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection
	control, _ := benchmark.Get("4.1")
	effective := ast.EffectiveCommands("USER")

	for _, cmd := range ast.GetInstructions("USER") {
		if len(cmd.Arguments) == 0 || !isRootUser(cmd.Arguments[0]) {
			continue
		}
		loc := &finding.Location{Path: a.path, Line: cmd.StartLine}

		if isOneOf(effective, cmd) {
			f := finding.New("CIS-4.1", "Final image runs as root", finding.SeverityMedium, target).
				WithDescription("The USER that applies to the final image is root, or a variable without a value, which has the same effect.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
			continue
		}

		f := finding.New("DS-USER-ROOT", "USER instruction sets root user", finding.SeverityMedium, target).
			WithDescription("Dockerfile explicitly sets USER to root, which should be avoided.").
			WithCategory(string(CategoryDockerfile)).
			WithLocation(loc).
			WithRemediation("Create and use a non-root user in the Dockerfile.")
		findings = append(findings, f)
	}

	if slices.Contains(effective, nil) {
		loc := &finding.Location{
			Path: a.path,
			Line: ast.FinalStage().StartLine,
		}
		f := finding.New("CIS-4.1", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDockerfile)).
			WithLocation(loc).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DockerfileAnalyzer) checkHealthcheck(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection
	control, _ := benchmark.Get("4.6")
	effective := ast.EffectiveCommands("HEALTHCHECK")

	if slices.Contains(effective, nil) {
		f := finding.New("CIS-4.6", control.Title, finding.SeverityLow, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDockerfile)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	for _, cmd := range effective {
		if cmd == nil || len(cmd.Arguments) == 0 ||
			!strings.EqualFold(cmd.Arguments[0], "NONE") {
			continue
		}
		loc := &finding.Location{Path: a.path, Line: cmd.StartLine}
		f := finding.New("CIS-4.6", "HEALTHCHECK explicitly disabled", finding.SeverityLow, target).
			WithDescription("Dockerfile disables health checks with HEALTHCHECK NONE.").
			WithCategory(string(CategoryDockerfile)).
			WithLocation(loc).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func isOneOf(commands []*parser.Command, cmd parser.Command) bool {
	return slices.ContainsFunc(commands, func(other *parser.Command) bool {
		return other != nil && other.StartLine == cmd.StartLine
	})
}

func (a *DockerfileAnalyzer) checkAddInstruction(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection

	for _, cmd := range ast.GetInstructions("ADD") {
		loc := &finding.Location{Path: a.path, Line: cmd.StartLine}
		sources := cmd.Arguments[:max(len(cmd.Arguments)-1, 0)]
		keepsArchives := slices.ContainsFunc(cmd.Flags, isNoUnpacking)

		if slices.ContainsFunc(sources, func(source string) bool {
			return !remoteSource.MatchString(source) &&
				(keepsArchives || !tarArchive.MatchString(source))
		}) {
			control, _ := benchmark.Get("4.9")
			f := finding.New("CIS-4.9", control.Title, finding.SeverityLow, target).
				WithDescription(control.Description).
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
		}

		checksum := checksumOption(cmd)
		if slices.ContainsFunc(sources, func(source string) bool {
			return remoteSource.MatchString(source) &&
				!isVerified(source, checksum)
		}) {
			f := finding.New("DS-ADD-URL", "ADD instruction fetches from URL", finding.SeverityMedium, target).
				WithDescription("The content behind a URL can change between builds, and ADD accepts whatever it gets unless it has a checksum to compare with. An empty variable is none, and neither is a shortened commit hash, because somebody can make another commit that starts with it.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation("Add --checksum=sha256:<digest>, or --checksum=<full commit hash> for a Git repository. If it comes from a build argument, write ${SUM:?}, so that the build stops without one. Alternatively use RUN with curl or wget and verify checksums of downloaded files.")
			findings = append(findings, f)
		}
	}

	return findings
}

func isNoUnpacking(flag string) bool {
	return strings.EqualFold(flag, noUnpacking)
}

func checksumOption(cmd parser.Command) string {
	for _, flag := range cmd.Flags {
		if checksum, isSet := strings.CutPrefix(flag, checksumFlag); isSet {
			return checksum
		}
	}
	return ""
}

func isVerified(source, checksum string) bool {
	address, fragment, _ := strings.Cut(source, "#")
	repository, query, _ := strings.Cut(address, "?")
	if !gitRepository.MatchString(repository) {
		startsWithText := checksum != "" && checksum[0] != '$'
		return startsWithText || requiredVariable.MatchString(checksum)
	}

	options, _ := url.ParseQuery(query)
	ref, _, _ := strings.Cut(fragment, ":")
	named := slices.Concat(options["checksum"], options["commit"])
	commit := cmp.Or(strings.Join(named, " "), checksum)
	return fullCommit.MatchString(cmp.Or(ref, options.Get("ref"))) ||
		fullCommit.MatchString(commit) ||
		requiredVariable.MatchString(commit)
}

func (a *DockerfileAnalyzer) checkSecrets(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection
	control, _ := benchmark.Get("4.10")

	for _, cmd := range ast.Commands {
		loc := &finding.Location{Path: a.path, Line: cmd.StartLine}

		for _, variable := range cmd.Variables() {
			isRequested := cmd.Instruction == "ARG" && variable.Value == ""
			if rules.IsSensitiveEnvName(variable.Name) &&
				(isRequested || rules.MayBeSecret(variable.Value)) {
				f := finding.New("CIS-4.10", "Sensitive variable in "+cmd.Instruction+": "+variable.Name, finding.SeverityHigh, target).
					WithDescription(control.Description).
					WithCategory(string(CategoryDockerfile)).
					WithLocation(loc).
					WithRemediation(control.Remediation).
					WithReferences(control.References...).
					WithCISControl(control.ToCISControl())
				findings = append(findings, f)
			}

			if rules.IsHighEntropyString(
				variable.Value,
				config.MinSecretLength,
				config.MinEntropyForSecret,
			) {
				f := finding.New("DS-HIGH-ENTROPY", "High entropy string in "+cmd.Instruction+" "+variable.Name+" (potential secret)", finding.SeverityMedium, target).
					WithDescription("Value in " + variable.Name + " has high entropy, indicating a potential hardcoded secret or key.").
					WithCategory(string(CategoryDockerfile)).
					WithLocation(loc).
					WithRemediation(control.Remediation)
				findings = append(findings, f)
			}
		}

		for _, secret := range rules.DetectSecrets(literalText(cmd)) {
			f := finding.New("CIS-4.10", "Potential "+secret.Description+" detected in Dockerfile", finding.SeverityHigh, target).
				WithDescription(secret.Description + ". " + control.Description).
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *DockerfileAnalyzer) checkLatestTag(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection

	for _, stage := range ast.Stages {
		if len(stage.Parents) > 0 || stage.Base == scratchImage {
			continue
		}

		image, err := reference.ParseNormalizedNamed(stage.Base)
		if err != nil {
			continue
		}
		loc := &finding.Location{Path: a.path, Line: stage.StartLine}

		if reference.IsNameOnly(image) {
			f := finding.New("DS-LATEST-TAG", "FROM uses implicit :latest tag", finding.SeverityMedium, target).
				WithDescription("Using implicit :latest tag makes builds non-reproducible and may introduce unexpected changes.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation(pinImages)
			findings = append(findings, f)
		}

		tagged, isTagged := image.(reference.Tagged)
		_, isPinned := image.(reference.Digested)
		if isTagged && !isPinned && tagged.Tag() == latestTag {
			f := finding.New("DS-LATEST-TAG", "FROM uses explicit :latest tag", finding.SeverityMedium, target).
				WithDescription("Using :latest tag makes builds non-reproducible and may introduce unexpected changes.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation(pinImages)
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *DockerfileAnalyzer) checkCurlPipe(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection

	for _, cmd := range ast.GetInstructions("RUN") {
		if rules.RunsDownload(literalText(cmd)) {
			loc := &finding.Location{Path: a.path, Line: cmd.StartLine}
			f := finding.New("DS-CURL-PIPE", "Piping curl/wget to shell detected", finding.SeverityHigh, target).
				WithDescription("Piping downloaded content directly to a shell is dangerous and can execute malicious code.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation("Download files first, verify checksums, then execute.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *DockerfileAnalyzer) checkSudo(
	target finding.Target,
	ast *parser.DockerfileAST,
) finding.Collection {
	var findings finding.Collection

	for _, cmd := range ast.GetInstructions("RUN") {
		if strings.Contains(literalText(cmd), "sudo ") {
			loc := &finding.Location{Path: a.path, Line: cmd.StartLine}
			f := finding.New("DS-SUDO", "sudo used in RUN instruction", finding.SeverityLow, target).
				WithDescription("Using sudo in Dockerfiles is usually unnecessary since commands run as root by default.").
				WithCategory(string(CategoryDockerfile)).
				WithLocation(loc).
				WithRemediation("Remove sudo from commands or use USER instruction to switch users.")
			findings = append(findings, f)
		}
	}

	return findings
}

func literalText(cmd parser.Command) string {
	heredocs := strings.Join(cmd.Heredocs, "")

	switch cmd.Instruction {
	case "ENV", "ARG", "LABEL", "RUN":
		return cmd.Original + "\n" + heredocs
	case "COPY", "ADD":
		return heredocs
	}
	return ""
}
