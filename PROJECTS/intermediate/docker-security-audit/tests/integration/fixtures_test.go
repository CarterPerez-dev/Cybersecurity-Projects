/*
©AngelaMos | 2026
fixtures_test.go

Tests: every fixture against the table in testdata/README.md

The table says how many findings of each severity a fixture has. The test
fails if docksec finds more or fewer. A rule that matches too much or too
little only shows up here if it changes one of these numbers.

Tests:
  TestFixtures_MatchReadme - one row for every fixture, with the counts a
scan returns

Connects to:
  testdata/README.md - the table
  docker/dockertest - serves the container fixtures to the real analyzer
*/

package integration_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/analyzer"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/docker/dockertest"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var (
	daemon dockertest.Daemon

	severityColumns = []finding.Severity{
		finding.SeverityCritical,
		finding.SeverityHigh,
		finding.SeverityMedium,
		finding.SeverityLow,
		finding.SeverityInfo,
	}
	tableRow = regexp.MustCompile(
		"(?m)^\\| `([^`]+/[^`]+)`((?: \\| \\d+){5}) \\|",
	)
	count = regexp.MustCompile(`\d+`)
)

func TestMain(m *testing.M) {
	os.Exit(daemon.RunTests(m))
}

func newFixtureAnalyzer(t *testing.T, path string) analyzer.Analyzer {
	t.Helper()

	switch filepath.Ext(path) {
	case ".Dockerfile":
		return analyzer.NewDockerfileAnalyzer(path)
	case ".yml":
		return analyzer.NewComposeAnalyzer(path)
	}

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var ctr container.InspectResponse
	require.NoError(t, json.Unmarshal(data, &ctr))
	daemon.Reset()
	daemon.AddContainer(ctr)

	client, err := docker.NewClient()
	require.NoError(t, err)
	return analyzer.NewContainerAnalyzer(client, config.New())
}

func TestFixtures_MatchReadme(t *testing.T) {
	fixtures := filepath.Join("..", "testdata")
	readme, err := os.ReadFile(filepath.Join(fixtures, "README.md"))
	require.NoError(t, err)

	documented := make(map[string][]int)
	for _, row := range tableRow.FindAllStringSubmatch(string(readme), -1) {
		for _, number := range count.FindAllString(row[2], -1) {
			n, err := strconv.Atoi(number)
			require.NoError(t, err)
			documented[row[1]] = append(documented[row[1]], n)
		}
	}

	paths, err := filepath.Glob(filepath.Join(fixtures, "*", "*"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	assert.Len(t, documented, len(paths), "one row for every fixture")

	for _, path := range paths {
		name, err := filepath.Rel(fixtures, path)
		require.NoError(t, err)
		name = filepath.ToSlash(name)

		findings, err := newFixtureAnalyzer(t, path).Analyze(t.Context())
		require.NoError(t, err, name)

		var counts []int
		row := fmt.Sprintf("| `%s` |", name)
		for _, severity := range severityColumns {
			found := len(findings.BySeverity(severity))
			counts = append(counts, found)
			row += fmt.Sprintf(" %d |", found)
		}
		assert.Equal(t, counts, documented[name], "the row should be %s", row)
	}
}
