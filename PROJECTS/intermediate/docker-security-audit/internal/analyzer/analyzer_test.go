/*
©AngelaMos | 2026
analyzer_test.go

Tests: what the scanner and the reports rely on in every analyzer

Tests:
  TestAnalyzers_ControlsMatchRules - Controls lists exactly the CIS rules
the analyzer's source reports, so --cis never accepts an unchecked one
  TestAnalyzers_CISFindingsCarryTheirControl - rule ID and control agree
  TestAnalyzers_SeverityMatchesControl - benchmark show prints the highest
severity a control can reach, which is what --fail-on has to be set to
  TestAnalyzers_FindingIDsAreUnique - no two findings of a scan share one

Connects to:
  analyzer.go - the interface under test
  helpers_test.go - inline compose files and Dockerfiles
*/

package analyzer

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/system"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func TestAnalyzers_ControlsMatchRules(t *testing.T) {
	reported := regexp.MustCompile(`"CIS-([\d.]+)"`)

	for file, analyzer := range map[string]Analyzer{
		"container.go":  &ContainerAnalyzer{},
		"daemon.go":     &DaemonAnalyzer{},
		"image.go":      &ImageAnalyzer{},
		"dockerfile.go": &DockerfileAnalyzer{},
		"compose.go":    &ComposeAnalyzer{},
	} {
		source, err := os.ReadFile(file)
		require.NoError(t, err)

		var controls []string
		for _, match := range reported.FindAllSubmatch(source, -1) {
			controls = append(controls, string(match[1]))
		}
		slices.Sort(controls)

		assert.NotEmpty(t, controls, file)
		assert.ElementsMatch(
			t,
			slices.Compact(controls),
			analyzer.Controls(),
			file,
		)
	}
}

func analyzeFixtures(t *testing.T) map[string]finding.Collection {
	t.Helper()
	fixtures := filepath.Join("..", "..", "tests", "testdata")
	scans := make(map[string]finding.Collection)

	for pattern, newAnalyzer := range map[string]func(string) Analyzer{
		filepath.Join("compose", "*.yml"): func(path string) Analyzer {
			return NewComposeAnalyzer(path)
		},
		filepath.Join("dockerfiles", "*"): func(path string) Analyzer {
			return NewDockerfileAnalyzer(path)
		},
	} {
		paths, err := filepath.Glob(filepath.Join(fixtures, pattern))
		require.NoError(t, err)
		require.NotEmpty(t, paths, pattern)

		for _, path := range paths {
			findings, err := newAnalyzer(path).Analyze(t.Context())
			require.NoError(t, err, path)
			scans[path] = findings
		}
	}

	for _, name := range []string{
		"privileged-container.json",
		"default-container.json",
		"unconfined-container.json",
	} {
		scans[name] = (&ContainerAnalyzer{}).analyzeContainer(
			loadContainerJSON(t, name),
		)
	}
	return scans
}

func violateEveryControl(t *testing.T) map[string]finding.Collection {
	t.Helper()
	scans := analyzeFixtures(t)

	sharesHost := loadContainerJSON(t, "default-container.json")
	sharesHost.HostConfig.UTSMode = "host"
	scans["container"] = (&ContainerAnalyzer{}).analyzeContainer(sharesHost)

	scans["Dockerfile"] = analyzeDockerfile(
		t,
		"FROM alpine:3.20\nHEALTHCHECK NONE\n",
	)
	scans["hook"] = analyzeCompose(
		t,
		hardenedService+
			"    post_start: [{command: a, privileged: true, user: root}]\n",
	)

	daemon.Reset()
	daemon.AddHistory("sha256:web", "ENV KEY=AKIAIOSFODNN7EXAMPLE")
	scans["images"] = scanImages(
		t,
		`{"Id": "sha256:web", "Config": {}}`,
		`{"Id": "sha256:api", "Config": {"Healthcheck": {"Test": ["NONE"]}}}`,
	)

	for name, change := range map[string]func(info *system.Info){
		"insecure daemon": func(info *system.Info) {
			withRegistries(t, "", "registry.example.com")(info)
			info.SecurityOptions = []string{"name=seccomp,profile=unconfined"}
			info.LiveRestoreEnabled = false
			info.ExperimentalBuild = true
			info.LoggingDriver = "none"
		},
		"daemon without seccomp": func(info *system.Info) {
			info.SecurityOptions = nil
		},
	} {
		findings, err := analyzeDaemon(t, change)
		require.NoError(t, err)
		scans[name] = findings
	}

	return scans
}

func TestAnalyzers_CISFindingsCarryTheirControl(t *testing.T) {
	for name, findings := range violateEveryControl(t) {
		for _, f := range findings {
			id, isCIS := strings.CutPrefix(f.RuleID, "CIS-")
			if !isCIS {
				continue
			}
			if assert.NotNil(t, f.CISControl, "%s: %s", name, f.Title) {
				assert.Equal(t, id, f.CISControl.ID, name)
				assert.NotEmpty(t, f.CISControl.Title, name)
			}
		}
	}
}

func TestAnalyzers_SeverityMatchesControl(t *testing.T) {
	highest := make(map[string]finding.Severity)
	for _, findings := range violateEveryControl(t) {
		for _, f := range findings {
			if id, isCIS := strings.CutPrefix(f.RuleID, "CIS-"); isCIS {
				highest[id] = max(highest[id], f.Severity)
			}
		}
	}

	for _, analyzer := range []Analyzer{
		&ContainerAnalyzer{}, &DaemonAnalyzer{}, &ImageAnalyzer{},
		&DockerfileAnalyzer{}, &ComposeAnalyzer{},
	} {
		for _, id := range analyzer.Controls() {
			severity, isReported := highest[id]
			control, _ := benchmark.Get(id)
			if assert.True(t, isReported, "nothing here violates %s", id) {
				assert.Equal(t, severity, control.Severity, id)
			}
		}
	}
}

func TestAnalyzers_FindingIDsAreUnique(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"

	scans := analyzeFixtures(t)
	scans["compose on one line"] = analyzeCompose(t, `services: {
  web: {cap_add: [SYS_ADMIN, SYS_PTRACE, NET_ADMIN], privileged: true,
    volumes: ["/etc:/a", "/root:/b", "/run/docker.sock:/c", "/run:/d"],
    environment: {A: "`+key+`-${X}-`+key+`", B: "`+key+`"},
    ports: ["53:53/tcp", "53:53/udp", "0.0.0.0:80:80", "0.0.0.0:81:81",
      "0.0.0.0:8080:80", "127.0.0.1:80:80", "[::1]:80:80"],
    use_api_socket: true, pre_start: [{command: a}, {command: b}],
    post_start: [{command: a, user: root}, {command: b, user: root}],
    pre_stop: [{command: a, user: root}]},
  api: {privileged: true, environment: [A=`+key+`, API_KEY=`+key+`]}}
`)
	scans["Dockerfile on one line"] = analyzeDockerfile(
		t,
		"FROM alpine:3.20\nENV A="+key+" DB_PASSWORD=hunter2-long"+
			" DB_PASS=hunter2 T=ghp_"+strings.Repeat("a1", 18)+"\n",
	)

	for name, findings := range scans {
		titles := make(map[string]string)
		for _, f := range findings {
			assert.NotContains(t, titles, f.ID, "%s: %s", name, f.Title)
			titles[f.ID] = f.Title
		}
	}
}
