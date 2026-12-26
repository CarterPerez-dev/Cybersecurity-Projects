/*
©AngelaMos | 2026
helpers_test.go

Shared setup for the analyzer tests

Points the Docker SDK at a fake daemon for the whole package and turns
inline compose files and Dockerfiles into findings through the public
Analyze() method. locate looks up the text of the line each finding points
at.

Connects to:
  docker/dockertest - fake daemon used by the daemon and image tests
  compose_test.go, dockerfile_test.go, daemon_test.go - callers
*/

package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/docker/dockertest"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var daemon dockertest.Daemon

func TestMain(m *testing.M) {
	os.Exit(daemon.RunTests(m))
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func analyzeCompose(t *testing.T, content string) finding.Collection {
	t.Helper()

	path := writeFile(t, "compose.yml", content)
	findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
	require.NoError(t, err)
	return findings
}

func analyzeDockerfile(t *testing.T, content string) finding.Collection {
	t.Helper()

	path := writeFile(t, "Dockerfile", content)
	findings, err := NewDockerfileAnalyzer(path).Analyze(t.Context())
	require.NoError(t, err)
	return findings
}

func byRule(
	findings finding.Collection,
	ruleID string,
) finding.Collection {
	var matching finding.Collection
	for _, f := range findings {
		if f.RuleID == ruleID {
			matching = append(matching, f)
		}
	}
	return matching
}

func describe(findings finding.Collection) string {
	if len(findings) == 0 {
		return "no findings"
	}

	var lines []string
	for _, f := range findings {
		line := fmt.Sprintf("[%s] %s %s", f.Severity, f.RuleID, f.Title)
		if f.Location != nil {
			line += fmt.Sprintf(" (line %d)", f.Location.Line)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func locate(content string, findings finding.Collection) []string {
	lines := strings.Split(content, "\n")

	var located []string
	for _, f := range findings {
		text := strings.TrimSpace(lines[f.Location.Line-1])
		located = append(located, f.RuleID+" "+text)
	}
	return located
}
