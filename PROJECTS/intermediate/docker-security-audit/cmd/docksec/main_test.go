/*
©AngelaMos | 2026
main_test.go

Tests: the command line, run in-process against a fake Docker daemon

Tests:
  TestRun_ExitCodes - 0, 1, and 2 for the outcomes the README lists
  TestRun_FilesWithoutDocker - only the default changes with --file
  TestRun_ReportsItsVersion - SARIF names the build that wrote it
  TestModuleVersion - the release Go recorded, or dev when there is none
  TestCommands_RejectUnusedArguments - a stray word after scan, version, or
benchmark list is an error, and so is a command that benchmark does not have
  TestBenchmarkList_FollowsTheNumbers - sections and controls, 5.9 before
5.10, and what a line says about a control
  TestScan_EmptyValueNamesItsFlag - what an unset variable leads to
  TestScan_HelpShowsOnlyRealDefaults - an empty list is not one
  TestReadme_CommandsWork - every docksec command in a README code block runs
  TestDocs_MergeCommand - README, lessons, and error messages name the same
one, which leaves variables and relative paths alone

Connects to:
  main.go - under test
  parser/composetree.go - MergeAdvice in the error messages
  docker/dockertest - fake daemon behind the real SDK client
*/

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker/dockertest"
	"github.com/CarterPerez-dev/docksec/internal/parser"
)

const (
	hardenedDockerfile = "FROM alpine:3.22\n" +
		"USER app\n" +
		"HEALTHCHECK CMD true\n"
	privilegedCompose = "services:\n" +
		"  web:\n" +
		"    image: nginx:1.29\n" +
		"    privileged: true\n"

	findings   = config.ExitFindings
	incomplete = config.ExitIncomplete
)

var daemon dockertest.Daemon

func TestMain(m *testing.M) {
	os.Exit(daemon.RunTests(m))
}

func enterProject(t *testing.T) {
	t.Helper()
	daemon.Reset()
	t.Chdir(t.TempDir())

	for name, content := range map[string]string{
		"Dockerfile":  hardenedDockerfile,
		"compose.yml": privilegedCompose,
	} {
		require.NoError(t, os.WriteFile(name, []byte(content), 0o600))
	}
}

func TestRun_ExitCodes(t *testing.T) {
	enterProject(t)

	for command, want := range map[string]int{
		"scan":                                              0,
		"scan -f Dockerfile --fail-on low":                  0,
		"scan -f compose.yml":                               0,
		"scan -f compose.yml --fail-on high":                findings,
		"scan -f gone.yml,compose.yml --fail-on low":        findings,
		"scan -f gone.yml":                                  incomplete,
		"scan -f gone.yml --fail-on high":                   incomplete,
		"scan -f Dockerfile compose.yml":                    incomplete,
		"scan --files compose.yml":                          incomplete,
		"scan --output yaml":                                incomplete,
		"scan --include-container web-[":                    incomplete,
		"scan --target imagez":                              incomplete,
		"scan -f compose.yml --severity hgih":               incomplete,
		"scan -f compose.yml --fail-on critcal":             incomplete,
		"scan -f compose.yml --fail-on=":                    incomplete,
		"scan --file= --fail-on high":                       incomplete,
		"scan --file= -f Dockerfile":                        incomplete,
		"scan -f Dockerfile --file=":                        incomplete,
		"scan -f Dockerfile,":                               incomplete,
		"scan --target= -f Dockerfile":                      incomplete,
		"scan --target=":                                    incomplete,
		"scan --include-container= --include-container db":  incomplete,
		"scan --include-container web":                      incomplete,
		"scan -f Dockerfile --include-container web":        incomplete,
		"scan -t images --include-container web":            incomplete,
		"scan -f Dockerfile --exclude-container web":        0,
		"scan --exclude-container=":                         incomplete,
		"scan -f compose.yml --cis= --cis 5.5":              incomplete,
		"scan -f compose.yml --severity=":                   incomplete,
		"scan -f compose.yml --output=":                     incomplete,
		"scan -f compose.yml --output-file=":                incomplete,
		"scan -f compose.yml --cis 9.9.9":                   incomplete,
		"scan -f Dockerfile --cis 5.5":                      incomplete,
		"scan -f compose.yml --cis 5.5 --fail-on low":       findings,
		"scan -f compose.yml --cis 5.10 --fail-on low":      0,
		"scan -f compose.yml --severity low --fail-on high": findings,
		"scan -f Dockerfile --workers=-5":                   incomplete,
		"scan -f Dockerfile --workers=0":                    incomplete,
		"scan -f Dockerfile --workers=1":                    0,
		"scan -f Dockerfile --workers=100":                  0,
		"scan -f compose.yml --severity HIGH":               0,
		"scan -f compose.yml --output JSON":                 0,
		"scan --target Images":                              0,
		"benchmark":                                         0,
		"benchmark shwo 5.5":                                incomplete,
		"benchmark extra":                                   incomplete,
		"benchmark show 5.5":                                0,
		"benchmark show 99.1":                               incomplete,
		"completion bsah":                                   incomplete,
	} {
		assert.Equal(t, want, run(strings.Fields(command)), command)
	}
}

func TestRun_FilesWithoutDocker(t *testing.T) {
	enterProject(t)
	daemon.Stop()

	for command, want := range map[string]int{
		"scan -f Dockerfile --fail-on low":       0,
		"scan -f compose.yml --fail-on high":     findings,
		"scan":                                   incomplete,
		"scan -f Dockerfile --target all":        incomplete,
		"scan -f Dockerfile --target images":     incomplete,
		"scan --target containers --fail-on low": incomplete,
	} {
		assert.Equal(t, want, run(strings.Fields(command)), command)
	}
}

func TestRun_ReportsItsVersion(t *testing.T) {
	enterProject(t)
	built := version
	version = "1.4.2"
	defer func() { version = built }()

	command := "scan -f Dockerfile -o sarif --output-file out.sarif"
	require.Zero(t, run(strings.Fields(command)))

	report, err := os.ReadFile("out.sarif")
	require.NoError(t, err)
	assert.Contains(t, string(report), `"version": "1.4.2"`)
}

func TestModuleVersion(t *testing.T) {
	for module, want := range map[string]string{
		"v1.4.2":  "v1.4.2",
		"(devel)": unreleased,
		"":        unreleased,
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: module}}
		assert.Equal(t, want, moduleVersion(info), "%q", module)
	}
}

func TestCommands_RejectUnusedArguments(t *testing.T) {
	for command, want := range map[string]string{
		"scan compose.yml":              `"compose.yml": use --file`,
		"scan --file a.yml compose.yml": `"compose.yml": use --file`,
		"version extra":                 `"extra"`,
		"benchmark list extra":          `"extra"`,
		"benchmark shwo 5.5":            `"shwo" for "docksec benchmark"`,
	} {
		root := newRootCmd()
		root.SetArgs(strings.Fields(command))
		assert.ErrorContains(t, root.Execute(), want, command)
	}
}

func TestBenchmarkList_FollowsTheNumbers(t *testing.T) {
	list, err := os.Create(filepath.Join(t.TempDir(), "list"))
	require.NoError(t, err)
	defer func() { _ = list.Close() }()

	stdout := os.Stdout
	os.Stdout = list
	exitCode := run([]string{"benchmark", "list"})
	os.Stdout = stdout
	require.Zero(t, exitCode)

	text, err := os.ReadFile(list.Name())
	require.NoError(t, err)
	order := regexp.MustCompile(`(?m)^\[.*\]$|5\.\d+ `).
		FindAllString(string(text), -1)

	want := []string{
		"[Host Configuration]",
		"[Docker Daemon Configuration]",
		"[Docker Daemon Configuration Files]",
		"[Container Images and Build Files]",
		"[Container Runtime]",
	}
	for number := range 32 {
		want = append(want, fmt.Sprintf("5.%d ", number+1))
	}
	want = append(
		want,
		"[Docker Security Operations]",
		"[Docker Swarm Configuration]",
	)
	assert.Equal(t, want, order)

	for _, line := range []string{
		"  S  5.1    L1 Ensure swarm mode is not Enabled, if not needed\n",
		"     4.8    L2 Ensure setuid and setgid permissions are removed\n",
	} {
		assert.Contains(t, string(text), line)
	}
}

func TestScan_EmptyValueNamesItsFlag(t *testing.T) {
	enterProject(t)

	root := newRootCmd()
	root.SetArgs([]string{"scan", "--file", "", "--file", "Dockerfile"})
	assert.ErrorContains(
		t,
		root.Execute(),
		`invalid argument "" for "-f, --file" flag: a value is required`,
	)
}

func TestScan_HelpShowsOnlyRealDefaults(t *testing.T) {
	var help strings.Builder
	root := newRootCmd()
	root.SetOut(&help)
	root.SetArgs([]string{"scan", "--help"})
	require.NoError(t, root.Execute())

	assert.Contains(t, help.String(), `--output string`)
	assert.Contains(t, help.String(), `(default "terminal")`)
	assert.Contains(t, help.String(), "--file strings")
	assert.NotContains(t, help.String(), "(default [])")
}

func TestReadme_CommandsWork(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	require.NoError(t, err)
	commands := regexp.MustCompile(`(?m)^docksec ([^#\n]+)`).
		FindAllStringSubmatch(string(readme), -1)
	require.NotEmpty(t, commands)

	for _, command := range commands {
		enterProject(t)
		args := strings.Fields(strings.ReplaceAll(command[1], "'", ""))
		assert.Zero(t, run(args), command[1])
	}
}

func TestDocs_MergeCommand(t *testing.T) {
	const merge = "docker compose config --no-interpolate --no-path-resolution"
	assert.Contains(t, parser.MergeAdvice, merge)

	lessons, err := filepath.Glob(filepath.Join("..", "..", "learn", "*.md"))
	require.NoError(t, err)
	require.NotEmpty(t, lessons)
	mentioned := regexp.MustCompile("docker compose config[^`\n]*")

	for _, file := range append(lessons, filepath.Join("..", "..", "README.md")) {
		text, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, command := range mentioned.FindAllString(string(text), -1) {
			assert.Equal(t, merge, command, file)
		}
	}
}
