/*
©AngelaMos | 2026
scanner_test.go

Tests: whole scans against a fake Docker daemon

Tests:
  TestRun_UnreadableFileIsNotClean - missing, broken, and unrelated files
  TestRun_FailedInspectIsNotClean - containers and images that cannot be read
  TestRun_RemovedTargetIsNotAFailure - gone between list and inspect
  TestRun_FailureKeepsOtherFindings - one failure does not hide the rest
  TestRun_EveryFormatNamesFailures - terminal, quiet, JSON, SARIF, JUnit
  TestRun_ThresholdOutranksFailure - ExitError wins over an incomplete scan
  TestRun_Interrupted - a cancelled scan leaves the previous report alone
  TestRun_FullDisk - a lost report is an error in every format
  TestRun_FilesNeedNoDaemon - files are scanned where Docker is not
  TestRun_FileKinds - any file name, and no file is skipped
  TestRun_ThresholdSeesHiddenFindings - the severity filter cannot let a
build pass
  TestRun_ManyFindings - more than a report lists: the worst is in it, and
the totals and the threshold count all of them
  TestRun_EveryFormatNamesTheFilters - terminal, JSON, SARIF, JUnit
  TestRun_ControlFilter - narrows the report and the threshold
  TestRun_ControlFilterKeepsRootUsers - root breaks the same control in
every kind of file
  TestRun_UnreadServicesAreNotClean - include and extends in compose files
  TestRun_StoppedContainersAreScanned - whatever docker ps -a lists
  TestRun_ContainerFilters - include and exclude patterns, with and without
the slash that docker inspect prints, and how many containers each leaves out
of a scan that also looks at the daemon and the images
  TestRun_MissingContainerIsNotClean - every include pattern has to match
  TestRun_ExcludedContainersAreNotAGap - nobody asked for them, but the report
is no all-clear without them
  TestRun_Quiet - totals without the findings
  TestRunAnalyzers_Workers - how many analyzers run at once, for as many
workers as there may be and for more
  TestNew_MalformedPattern - a filter that can match nothing is an error
  TestNew_UncheckedControls - a control nothing looks at never passes

Connects to:
  scanner.go - under test
  docker/dockertest - fake daemon behind the real SDK client
*/

package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/analyzer"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker/dockertest"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const (
	previousReport = "previous report"
	allClear       = "No security issues found."
	privilegedMark = "[CRITICAL]"

	privilegedService = `
services:
  web:
    image: nginx:1.29
    privileged: true
`
	otherwiseHardened = privilegedService + `    user: "1000:1000"
    read_only: true
    mem_limit: 1g
    cpus: 1
    pids_limit: 100
`
	hardenedDockerfile = "FROM alpine:3.22\nUSER app\nHEALTHCHECK CMD true\n"
)

var daemon dockertest.Daemon

func TestMain(m *testing.M) {
	os.Exit(daemon.RunTests(m))
}

func addPrivilegedContainer(name string) {
	daemon.AddContainer(container.InspectResponse{
		ID:         name + "-id",
		Name:       "/" + name,
		HostConfig: &container.HostConfig{Privileged: true},
	})
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func scan(
	t *testing.T,
	configure func(cfg *config.Config),
) (string, error) {
	t.Helper()
	return scanWithContext(t.Context(), t, configure)
}

func scanWithContext(
	ctx context.Context,
	t *testing.T,
	configure func(cfg *config.Config),
) (string, error) {
	t.Helper()

	cfg := config.New()
	cfg.Targets = []string{"containers"}
	cfg.OutputFile = writeFile(t, "report", previousReport)
	configure(cfg)

	s, err := New(cfg)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	scanErr := s.Run(ctx)
	report, err := os.ReadFile(cfg.OutputFile)
	require.NoError(t, err)
	return string(report), scanErr
}

func TestRun_UnreadableFileIsNotClean(t *testing.T) {
	daemon.Reset()

	for name, path := range map[string]string{
		"missing Dockerfile": filepath.Join(t.TempDir(), "Dockerfile"),
		"missing compose":    filepath.Join(t.TempDir(), "compose.yml"),
		"broken YAML":        writeFile(t, "compose.yml", "services: [web"),
		"no services":        writeFile(t, "values.yml", "replicas: 3\n"),
		"endless alias":      writeFile(t, "loop.yml", "services: &s {web: *s}\n"),
		"no stages":          writeFile(t, "Dockerfile", "ARG TAG=1\n"),
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Files = []string{path}
			cfg.FailOn = "low"
		})

		assert.Error(t, err, name)
		assert.Contains(t, report, "Not scanned: ", name)
		assert.Contains(t, report, path, name)
		assert.NotContains(t, report, allClear, name)
	}
}

func addUninspectable(status int) {
	for _, name := range []string{"web", "db"} {
		addPrivilegedContainer(name)
		daemon.AddImage(image.InspectResponse{ID: "sha256:" + name})
		daemon.FailInspect(name+"-id", status)
		daemon.FailInspect("sha256:"+name, status)
	}
}

func TestRun_FailedInspectIsNotClean(t *testing.T) {
	daemon.Reset()
	addUninspectable(http.StatusInternalServerError)

	for _, target := range []string{"containers", "images"} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = []string{target}
		})

		assert.Error(t, err, target)
		assert.Equal(t, 2, strings.Count(report, "Not scanned: "), report)
		assert.NotContains(t, report, allClear, target)
	}
}

func TestRun_RemovedTargetIsNotAFailure(t *testing.T) {
	daemon.Reset()
	addUninspectable(http.StatusNotFound)

	report, err := scan(t, func(cfg *config.Config) {
		cfg.Targets = []string{"containers", "images"}
	})

	require.NoError(t, err)
	assert.Contains(t, report, allClear)
}

func TestRun_FailureKeepsOtherFindings(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("broken")
	addPrivilegedContainer("web")
	daemon.FailInspect("broken-id", http.StatusInternalServerError)

	report, err := scan(t, func(cfg *config.Config) {
		cfg.Files = []string{
			filepath.Join(t.TempDir(), "Dockerfile"),
			writeFile(t, "compose.yml", privilegedService),
		}
	})

	assert.Error(t, err)
	assert.Equal(t, 2, strings.Count(report, "Not scanned: "), report)
	assert.Contains(t, report, "broken-id")
	assert.Equal(t, 2, strings.Count(report, privilegedMark), report)
}

func TestRun_EveryFormatNamesFailures(t *testing.T) {
	daemon.Reset()

	for format, want := range map[string]string{
		"terminal": "Not scanned: dockerfile:",
		"json":     `"errors": [`,
		"sarif":    `"executionSuccessful": false`,
		"junit":    `Scan" tests="1" failures="0" errors="1"`,
	} {
		for _, quiet := range []bool{false, true} {
			report, err := scan(t, func(cfg *config.Config) {
				cfg.Files = []string{"/nonexistent/Dockerfile"}
				cfg.Output = format
				cfg.Quiet = quiet
			})

			assert.Error(t, err, format)
			assert.Contains(t, report, want, format)
			assert.Contains(t, report, "/nonexistent/Dockerfile", format)
			assert.NotContains(t, report, "All security checks", format)
		}
	}
}

func TestRun_ThresholdOutranksFailure(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("web")

	configure := func(failOn string) func(cfg *config.Config) {
		return func(cfg *config.Config) {
			cfg.Files = []string{"/nonexistent/Dockerfile"}
			cfg.FailOn = failOn
		}
	}

	var exitErr *ExitError
	_, err := scan(t, configure("critical"))
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, config.ExitFindings, exitErr.Code)

	_, err = scan(t, configure(""))
	require.Error(t, err)
	assert.NotErrorAs(t, err, &exitErr)
}

func TestRun_Interrupted(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("web")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	daemon.OnInspect(cancel)

	report, err := scanWithContext(ctx, t, func(*config.Config) {})

	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, previousReport, report)
}

func TestRun_FullDisk(t *testing.T) {
	const fullDisk = "/dev/full"
	if _, err := os.Stat(fullDisk); err != nil {
		t.Skip("this system has no " + fullDisk)
	}
	daemon.Reset()

	for _, format := range []string{"terminal", "json", "sarif", "junit"} {
		cfg := config.New()
		cfg.Output = format
		cfg.OutputFile = fullDisk

		s, err := New(cfg)
		require.NoError(t, err, format)
		assert.ErrorIs(t, s.Run(t.Context()), syscall.ENOSPC, format)
		assert.NoError(t, s.Close())
	}
}

func TestRun_FilesNeedNoDaemon(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("unrelated")
	files := []string{writeFile(t, "Dockerfile", hardenedDockerfile)}

	filesOnly := func(cfg *config.Config) {
		cfg.Targets = nil
		cfg.Files = files
		cfg.FailOn = "low"
	}
	withContainers := func(cfg *config.Config) {
		filesOnly(cfg)
		cfg.Targets = []string{"containers"}
	}

	report, err := scan(t, filesOnly)
	require.NoError(t, err)
	assert.Contains(t, report, allClear)

	report, err = scan(t, withContainers)
	assert.Error(t, err)
	assert.Contains(t, report, "container:unrelated")

	daemon.Stop()

	report, err = scan(t, filesOnly)
	require.NoError(t, err)
	assert.Contains(t, report, allClear)

	report, err = scan(t, withContainers)
	assert.ErrorContains(t, err, "docker daemon not accessible")
	assert.Equal(t, previousReport, report)
}

func TestRun_FileKinds(t *testing.T) {
	daemon.Reset()

	const (
		dockerfile = "FROM nginx\n"
		untagged   = "FROM uses implicit :latest tag"
		notScanned = "Not scanned: "
	)

	for name, tc := range map[string]struct{ content, want string }{
		"Dockerfile":                {dockerfile, untagged},
		"docker/Dockerfile.prod":    {dockerfile, untagged},
		"Dockerfile-dev":            {dockerfile, untagged},
		"app.Dockerfile":            {dockerfile, untagged},
		"build/app.dockerfile":      {dockerfile, untagged},
		"Containerfile":             {dockerfile, untagged},
		"compose.yaml":              {privilegedService, privilegedMark},
		"docker-compose.prod.yml":   {privilegedService, privilegedMark},
		"COMPOSE.YML":               {privilegedService, privilegedMark},
		"notes.txt":                 {"Buy milk\n", notScanned},
		"Dockerfile.dockerignore":   {"node_modules\n", notScanned},
		"docker-compose.yml.backup": {privilegedService, notScanned},
		"compose.json": {
			`{"services": {"web": {"privileged": true}}}`,
			privilegedMark,
		},
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{writeFile(t, name, tc.content)}
		})
		assert.Contains(t, report, tc.want, name)
		assert.Equal(t, tc.want == notScanned, err != nil, name)
	}
}

func TestRun_ThresholdSeesHiddenFindings(t *testing.T) {
	daemon.Reset()

	for name, tc := range map[string]struct{ severity, failOn string }{
		"less severe filter": {"medium", "medium"},
		"same as the gate":   {"high", "high"},
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{
				writeFile(t, "compose.yml", otherwiseHardened),
			}
			cfg.Severity = []string{tc.severity}
			cfg.FailOn = tc.failOn
		})

		var exitErr *ExitError
		require.ErrorAs(t, err, &exitErr, name)
		assert.Contains(t, exitErr.Message, "CRITICAL", name)
		assert.NotContains(t, report, privilegedMark, name)
		assert.NotContains(t, report, allClear, name)
	}
}

func TestRun_ManyFindings(t *testing.T) {
	const (
		service            = "    image: nginx:1.29\n"
		findingsPerService = 5
		services           = config.MaxListedFindings/findingsPerService + 1
		total              = services*findingsPerService + 1
	)
	daemon.Reset()

	var content strings.Builder
	content.WriteString("services:\n")
	for i := range services - 1 {
		fmt.Fprintf(&content, "  web%d:\n%s", i, service)
	}
	content.WriteString("  last:\n" + service + "    privileged: yes\n")
	file := writeFile(t, "compose.yml", content.String())

	for _, isQuiet := range []bool{false, true} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{file}
			cfg.Quiet = isQuiet
			cfg.FailOn = "medium"
		})

		var exitErr *ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, fmt.Sprintf(
			"findings at or above MEDIUM severity: %d, the worst is CRITICAL",
			total,
		), exitErr.Message)

		for _, want := range []string{
			fmt.Sprintf("Total findings: %d\n", total), "CRITICAL: 1\n",
		} {
			assert.Equal(t, 1, strings.Count(report, want), want)
		}
		listed := strings.Count(report, "Service 'last' runs in privileged")
		assert.Equal(t, !isQuiet, listed == 1, "quiet: %t", isQuiet)
	}
}

func TestRun_EveryFormatNamesTheFilters(t *testing.T) {
	daemon.Reset()
	file := writeFile(t, "compose.yml", privilegedService)

	for format, shown := range map[string]struct{ controls, severities string }{
		"terminal": {
			"Left out by --cis 5.10,5.11: 5 findings (1 CRITICAL, 4 MEDIUM)",
			"Left out by --severity info,low: 1 finding (1 MEDIUM)",
		},
		"json": {`"by": "--cis 5.10,5.11"`, `"by": "--severity info,low"`},
		"sarif": {
			"Left out by --cis 5.10,5.11: 5 findings (1 CRITICAL, 4 MEDIUM)",
			"Left out by --severity info,low: 1 finding (1 MEDIUM)",
		},
		"junit": {
			`"Left out by --cis 5.10,5.11"`,
			`"Left out by --severity info,low"`,
		},
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{file}
			cfg.Output = format
			cfg.CISControls = []string{"5.10", "5.11"}
			cfg.Severity = []string{"info", "low"}
		})
		require.NoError(t, err, format)
		assert.Contains(t, report, shown.controls, format)
		assert.Contains(t, report, shown.severities, format)
	}
}

func TestRun_ControlFilter(t *testing.T) {
	daemon.Reset()

	scanFor := func(control, failOn string) (string, error) {
		return scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{
				writeFile(t, "compose.yml", privilegedService),
			}
			cfg.CISControls = []string{control}
			cfg.FailOn = failOn
		})
	}

	report, err := scanFor("5.5", "critical")
	assert.Error(t, err)
	assert.Contains(t, report, privilegedMark)
	assert.Contains(t, report, "Total findings: 1\n")

	report, err = scanFor("5.10", "low")
	require.NoError(t, err)
	assert.Contains(t, report, "No findings match the filters.")
	assert.NotContains(t, report, allClear)
}

func TestRun_ControlFilterKeepsRootUsers(t *testing.T) {
	daemon.Reset()

	for name, content := range map[string]string{
		"Dockerfile": "FROM alpine:3.22\nUSER root\nHEALTHCHECK CMD true\n",
		"compose.yml": strings.NewReplacer(
			"1000:1000", "root", "privileged: true", "privileged: false",
		).Replace(otherwiseHardened),
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{writeFile(t, name, content)}
			cfg.CISControls = []string{"4.1"}
			cfg.FailOn = "low"
		})

		var exitErr *ExitError
		require.ErrorAs(t, err, &exitErr, name)
		assert.Contains(t, report, "CIS: 4.1 - ", name)
		assert.Contains(t, report, "Total findings: 1\n", name)
	}
}

func TestRun_UnreadServicesAreNotClean(t *testing.T) {
	daemon.Reset()

	hardened := strings.Replace(
		otherwiseHardened,
		"    privileged: true\n",
		"",
		1,
	)
	for file, content := range map[string]string{
		"db.yml":   "include: [db.yml]\n" + hardened,
		"base.yml": hardened + "    extends: {file: base.yml, service: a}\n",
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.Files = []string{writeFile(t, "compose.yml", content)}
			cfg.FailOn = "low"
		})

		assert.Error(t, err, file)
		assert.Contains(t, report, "compose.yml: "+file+": ")
		assert.NotContains(t, report, allClear, file)
	}
}

func TestRun_StoppedContainersAreScanned(t *testing.T) {
	daemon.Reset()
	for name, state := range map[string]*container.State{
		"never-started": {Status: container.StateCreated},
		"stopped":       {Status: container.StateExited},
		"running":       {Status: container.StateRunning, Running: true},
	} {
		daemon.AddContainer(container.InspectResponse{
			ID:         name + "-id",
			Name:       "/" + name,
			State:      state,
			HostConfig: &container.HostConfig{Privileged: true},
		})
	}

	report, err := scan(t, func(cfg *config.Config) {
		cfg.CISControls = []string{"5.5"}
	})
	require.NoError(t, err)
	assert.Equal(t, 3, strings.Count(report, privilegedMark), report)
}

func TestRun_ContainerFilters(t *testing.T) {
	daemon.Reset()
	for _, name := range []string{"web-1", "web-2", "db"} {
		addPrivilegedContainer(name)
	}

	leftOutBy := regexp.MustCompile("Left out by .*")
	for _, tc := range []struct {
		include, exclude, want, leftOut []string
	}{
		{nil, nil, []string{"web-1", "web-2", "db"}, nil},
		{nil, []string{"web-*"}, []string{"db"}, []string{
			"Left out by --exclude-container web-*: 2 containers",
		}},
		{nil, []string{"web"}, []string{"web-1", "web-2", "db"}, []string{
			"Left out by --exclude-container web: 0 containers",
		}},
		{[]string{"db"}, nil, []string{"db"}, []string{
			"Left out by --include-container db: 2 containers",
		}},
		{[]string{"/db"}, nil, []string{"db"}, []string{
			"Left out by --include-container /db: 2 containers",
		}},
		{nil, []string{"/web-*"}, []string{"db"}, []string{
			"Left out by --exclude-container /web-*: 2 containers",
		}},
		{[]string{"d?", "web-1"}, nil, []string{"web-1", "db"}, []string{
			"Left out by --include-container d?,web-1: 1 container",
		}},
		{[]string{"web-*"}, []string{"*-2", "db"}, []string{"web-1"}, []string{
			"Left out by --include-container web-*: 1 container",
			"Left out by --exclude-container *-2,db: 1 container",
		}},
	} {
		report, err := scan(t, func(cfg *config.Config) {
			cfg.Targets = nil
			cfg.IncludeContainers = tc.include
			cfg.ExcludeContainers = tc.exclude
		})
		require.NoError(t, err)

		var scanned []string
		for _, name := range []string{"web-1", "web-2", "db"} {
			if strings.Contains(report, "container:"+name) {
				scanned = append(scanned, name)
			}
		}
		options := fmt.Sprintf(
			"include %v, exclude %v",
			tc.include,
			tc.exclude,
		)
		assert.Equal(t, tc.want, scanned, options)
		assert.Equal(
			t,
			tc.leftOut,
			leftOutBy.FindAllString(report, -1),
			options,
		)
	}
}

func TestRun_MissingContainerIsNotClean(t *testing.T) {
	for _, tc := range []struct {
		containers, missing []string
	}{
		{nil, []string{"web", "cache"}},
		{[]string{"web-1", "db"}, []string{"web", "cache"}},
		{[]string{"web-1", "cache"}, []string{"web"}},
	} {
		daemon.Reset()
		for _, name := range tc.containers {
			addPrivilegedContainer(name)
		}

		report, err := scan(t, func(cfg *config.Config) {
			cfg.IncludeContainers = []string{"web", "cache"}
			cfg.CISControls = []string{"5.10"}
		})
		assert.Error(t, err)
		assert.NotContains(t, report, allClear)

		var want []string
		for _, pattern := range tc.missing {
			want = append(want, fmt.Sprintf(
				"--include-container %q matches none of %d containers",
				pattern,
				len(tc.containers),
			))
		}
		missing := regexp.MustCompile(
			`--include-container ".*" .* containers`,
		)
		assert.Equal(t, want, missing.FindAllString(report, -1))
	}
}

func TestRun_ExcludedContainersAreNotAGap(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("web-1")

	for _, include := range [][]string{nil, {"web-*"}} {
		for _, format := range []string{"terminal", "json", "sarif", "junit"} {
			report, err := scan(t, func(cfg *config.Config) {
				cfg.IncludeContainers = include
				cfg.ExcludeContainers = []string{"web-*"}
				cfg.Output = format
			})
			require.NoError(t, err)
			assert.Contains(t, report, "--exclude-container web-*", format)
			assert.NotContains(t, report, allClear, format)
			assert.NotContains(t, report, "All security checks", format)
		}
	}
}

func TestRun_Quiet(t *testing.T) {
	daemon.Reset()
	addPrivilegedContainer("web")

	full, err := scan(t, func(*config.Config) {})
	require.NoError(t, err)
	quiet, err := scan(t, func(cfg *config.Config) { cfg.Quiet = true })
	require.NoError(t, err)

	assert.Contains(t, full, privilegedMark)
	assert.NotContains(t, quiet, privilegedMark)
	assert.Contains(t, quiet, "CRITICAL:")
	assert.True(t, strings.HasSuffix(full, quiet), quiet)
}

type gauge struct {
	mu            sync.Mutex
	running, peak int
}

func (g *gauge) Name() string {
	return "gauge"
}

func (g *gauge) Controls() []string {
	return nil
}

func (g *gauge) Analyze(context.Context) (finding.Collection, error) {
	g.change(1)
	time.Sleep(time.Second)
	g.change(-1)
	return nil, nil
}

func (g *gauge) change(by int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.running += by
	g.peak = max(g.peak, g.running)
}

func TestRunAnalyzers_Workers(t *testing.T) {
	for requested, want := range map[int]int{
		1:                         1,
		config.DefaultWorkerCount: config.DefaultWorkerCount,
		config.MaxWorkers:         config.MaxWorkers,
		config.MaxWorkers * 10:    config.MaxWorkers,
	} {
		synctest.Test(t, func(t *testing.T) {
			g := &gauge{}
			s := &Scanner{
				cfg:    &config.Config{Workers: requested},
				logger: slog.New(slog.DiscardHandler),
			}

			s.runAnalyzers(
				t.Context(),
				slices.Repeat([]analyzer.Analyzer{g}, 2*config.MaxWorkers),
			)
			assert.Equal(t, want, g.peak, "%d workers", requested)
		})
	}
}

func TestNew_MalformedPattern(t *testing.T) {
	for _, pattern := range []string{"[", "web-[1", "[]", `web\`, "", "/"} {
		for _, configure := range []func(cfg *config.Config){
			func(cfg *config.Config) {
				cfg.IncludeContainers = []string{"db", pattern}
			},
			func(cfg *config.Config) {
				cfg.ExcludeContainers = []string{pattern}
			},
		} {
			cfg := config.New()
			configure(cfg)

			_, err := New(cfg)
			assert.ErrorContains(t, err, "container name pattern", pattern)
		}
	}
}

func TestNew_UncheckedControls(t *testing.T) {
	for _, tc := range []struct {
		control   string
		files     []string
		isChecked bool
	}{
		{"9.9.9", nil, false},
		{"2.2", nil, false},
		{"5.5", nil, true},
		{"2.17", nil, true},
		{"4.9", nil, false},
		{"4.9", []string{"Dockerfile"}, true},
		{"5.5", []string{"Dockerfile"}, false},
		{"5.5", []string{"Dockerfile", "compose.yml"}, true},
		{"5.26", []string{"compose.yml"}, false},
	} {
		cfg := config.New()
		cfg.Files = tc.files
		cfg.CISControls = []string{tc.control}

		_, err := New(cfg)
		if tc.isChecked {
			assert.NoError(t, err, "%s in %v", tc.control, tc.files)
			continue
		}
		assert.ErrorContains(t, err, `"`+tc.control+`"`)
		assert.ErrorContains(t, err, "4.1", "names the checked ones")
	}
}
