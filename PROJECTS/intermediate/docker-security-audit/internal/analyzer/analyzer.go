/*
©AngelaMos | 2026
analyzer.go

Analyzer interface, category constants, and checks shared by several
analyzer implementations

Analyzer is the common interface implemented by ContainerAnalyzer,
DaemonAnalyzer, ImageAnalyzer, DockerfileAnalyzer, and ComposeAnalyzer.
Controls names the CIS controls an analyzer can report. Without it,
nobody could tell a control that passed from one that was never checked.
The same goes for a target that the options leave out. An analyzer that
does so is a Skipper, and says how many targets that were.
Three of the Category constants are CIS Docker Benchmark sections, the
other two are for Dockerfiles and compose files. Every finding produced in
this package has one of them. Images, Dockerfiles, and compose files all
name a user as user[:group], images expose ports, and compose files
publish them, so isRootUser and isPrivilegedPort live here. Docker runs a
container as root if the user has no name.

Key exports:
  Analyzer - interface with Name(), Controls(), and Analyze(ctx)
(finding.Collection, error)
  Result - findings, skipped targets, and error from a single analyzer run
  Skipper - interface of an analyzer that leaves out targets
  Skipped - how many targets each option left out
  Category - string type for finding categories

Connects to:
  scanner.go - builds and runs a []Analyzer
  container.go, daemon.go, image.go, dockerfile.go, compose.go - implement
Analyzer
*/

package analyzer

import (
	"context"
	"strconv"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

type Analyzer interface {
	Name() string
	Controls() []string
	Analyze(ctx context.Context) (finding.Collection, error)
}

type Result struct {
	Analyzer string
	Findings finding.Collection
	Skipped  Skipped
	Error    error
}

type Skipper interface {
	Skipped() Skipped
}

type Skipped struct {
	NotIncluded int
	Excluded    int
}

type Category string

const (
	CategoryContainerRuntime Category = "Container Runtime"
	CategoryDaemon           Category = "Docker Daemon Configuration"
	CategoryImage            Category = "Container Images and Build Files"
	CategoryDockerfile       Category = "Dockerfile"
	CategoryCompose          Category = "Docker Compose"
)

const firstUnprivilegedPort = 1024

func isRootUser(user string) bool {
	name, _, _ := strings.Cut(user, ":")
	if name == "" || name == "root" {
		return true
	}
	uid, err := strconv.Atoi(name)
	return err == nil && uid == 0
}

func isPrivilegedPort(port string) bool {
	first, _, _ := strings.Cut(port, "-")
	number, err := strconv.Atoi(first)
	return err == nil && number > 0 && number < firstUnprivilegedPort
}
