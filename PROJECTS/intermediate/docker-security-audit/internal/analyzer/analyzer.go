/*
©AngelaMos | 2026
analyzer.go

Analyzer interface, CIS category constants, and checks shared by all
analyzer implementations

Analyzer is the common interface implemented by ContainerAnalyzer,
DaemonAnalyzer, ImageAnalyzer, DockerfileAnalyzer, and ComposeAnalyzer.
Controls names the CIS controls an analyzer can report. Without it,
nobody could tell a control that passed from one that was never checked.
The Category constants align with CIS Docker Benchmark sections and
appear on every finding produced in this package. Images, Dockerfiles,
and compose files all name a user as user[:group], and images and
compose files both publish ports, so isRootUser and isPrivilegedPort
live here. Docker runs a container as root if the user has no name.

Key exports:
  Analyzer - interface with Name(), Controls(), and Analyze(ctx)
(finding.Collection, error)
  Result - findings and error from a single analyzer run
  Category - string type for CIS-aligned finding categories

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

// Analyzer defines the interface for security analyzers that inspect
// Docker environments and produce security findings.
type Analyzer interface {
	Name() string
	Controls() []string
	Analyze(ctx context.Context) (finding.Collection, error)
}

// Result holds the output of a single analyzer run, including any
// findings discovered and any error encountered during analysis.
type Result struct {
	Analyzer string
	Findings finding.Collection
	Error    error
}

// Category represents a grouping for security findings, typically
// aligned with CIS Docker Benchmark sections.
type Category string

// Categories for organizing security findings by CIS Docker Benchmark section.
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
