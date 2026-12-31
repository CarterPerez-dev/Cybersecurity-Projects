/*
©AngelaMos | 2026
reporter_test.go

Tests: where reports go, and what every format has to say

testdata has one report in each format, of the same three findings, two
options that left something out, and one target that was not scanned.

Tests:
  TestReporters_WholeReport - every field of every part, as in testdata
  TestNewReporter_LeavesPreviousReport - the output file is not opened
until there is a report
  TestNewReporter_FormatNames - in any case, like the other options
  TestReporters_WriteErrors - a report without its last byte is an error
  TestReporters_OutputFile - the file has the report and nothing else
  TestReporters_OutputFileInMissingDirectory - the error names the file
  TestReporters_NameEveryFilter - an empty report says what emptied it
  TestReporters_ListTheWorstFindings - above the limit, with the number of
the others, and next to a filter
  TestSelectFormat_Colors - for a terminal, unless the environment says no

Connects to:
  reporter.go - under test
  content.go - Content, which every format gets
*/

package report

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var (
	errDiskFull = errors.New("no space left on device")
	formats     = []string{"terminal", "json", "sarif", "junit"}
)

type smallDisk struct{ free int }

func (d *smallDisk) Write(data []byte) (int, error) {
	if len(data) > d.free {
		return 0, errDiskFull
	}
	d.free -= len(data)
	return len(data), nil
}

func render(
	t *testing.T,
	w io.Writer,
	cfg *config.Config,
	content Content,
) error {
	t.Helper()

	newReporter, err := selectFormat(cfg)
	require.NoError(t, err)
	return newReporter(w).Report(content)
}

func renderAs(t *testing.T, format string, content Content) string {
	t.Helper()

	cfg := config.New()
	cfg.Output = format
	cfg.Version = "1.4.2"
	var out strings.Builder
	require.NoError(t, render(t, &out, cfg, content))
	return out.String()
}

func privilegedWeb() *finding.Finding {
	return finding.New(
		"CIS-5.5",
		"Service 'web' runs in privileged mode",
		finding.SeverityCritical,
		finding.Target{Type: finding.TargetCompose, Name: "compose.yml"},
	)
}

func rated(title string, severity finding.Severity) *finding.Finding {
	return finding.New("X", title, severity, finding.Target{})
}

func mixedContent() Content {
	const (
		useCopy      = "Ensure that COPY is used instead of ADD in Dockerfiles"
		noPrivileged = "Ensure that privileged containers are not used"
		buildFiles   = "Container Images and Build Files"
		runtime      = "Container Runtime"
	)

	copied := finding.New("CIS-4.9", useCopy, finding.SeverityLow, finding.Target{
		Type: finding.TargetDockerfile, Name: "Dockerfile",
	}).
		WithCategory("Dockerfile").
		WithDescription("ADD does more than its name says.").
		WithRemediation("Use COPY.").
		WithReferences(
			"https://docs.docker.com/build/building/best-practices/#add-or-copy",
		).
		WithLocation(&finding.Location{Path: "Dockerfile", Line: 3}).
		WithCISControl(&finding.CISControl{
			ID: "4.9", Section: buildFiles, Title: useCopy,
			Description: "COPY is more predictable.", Level: 1,
		})

	privileged := finding.New(
		"CIS-5.5",
		noPrivileged,
		finding.SeverityCritical,
		finding.Target{
			Type: finding.TargetContainer,
			Name: "web",
			ID:   "3f1c2a9b8d7e4f60",
		},
	).
		WithCategory(runtime).
		WithDescription("Full access to <every> device & file.").
		WithRemediation("Do not use --privileged.").
		WithReferences(
			"https://docs.docker.com/privileged/",
			"https://example.com/",
		).
		WithCISControl(&finding.CISControl{
			ID: "5.5", Section: runtime, Title: noPrivileged,
			Description: "Privileged containers have all capabilities.",
			Scored:      true, Level: 2,
		})

	port := finding.New(
		"DS-IMG-PRIVPORT",
		"Image exposes privileged ports: 80",
		finding.SeverityInfo,
		finding.Target{
			Type: finding.TargetImage,
			Name: "web:1.4",
			ID:   "sha256:4bcff63911fcb444",
		},
	).
		WithCategory(buildFiles).
		WithDescription("Only matters with --network host.").
		WithRemediation("Use a port above 1023.")

	return Content{
		Findings: finding.Collection{copied, privileged, port},
		LeftOut: []Omission{
			{By: "--exclude-container test-*,ci-*", Containers: new(4)},
			{By: "--severity critical,low,info", Findings: finding.Collection{
				rated("no memory limit", finding.SeverityMedium),
				rated("no CPU limit", finding.SeverityMedium),
				rated("host network", finding.SeverityHigh),
			}},
		},
		Failures: []error{errors.New("image: inspecting image api: timeout")},
	}
}

func TestReporters_WholeReport(t *testing.T) {
	for format, file := range map[string]string{
		"terminal": "report.txt",
		"json":     "report.json",
		"sarif":    "report.sarif",
		"junit":    "report.xml",
	} {
		want, err := os.ReadFile(filepath.Join("testdata", file))
		require.NoError(t, err)

		synctest.Test(t, func(t *testing.T) {
			assert.Equal(
				t,
				string(want),
				renderAs(t, format, mixedContent()),
				file,
			)
		})
	}
}

func TestNewReporter_LeavesPreviousReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report")
	require.NoError(t, os.WriteFile(path, []byte("previous"), 0o600))

	for _, format := range append(formats, "jsn") {
		cfg := config.New()
		cfg.Output = format
		cfg.OutputFile = path

		_, err := NewReporter(cfg)
		assert.Equal(t, format == "jsn", err != nil, format)

		content, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "previous", string(content), format)
	}
}

func TestNewReporter_FormatNames(t *testing.T) {
	for _, format := range formats {
		usual, err := NewReporter(&config.Config{Output: format})
		require.NoError(t, err)

		for _, name := range []string{
			strings.ToUpper(format), " " + format,
		} {
			reporter, err := NewReporter(&config.Config{Output: name})
			require.NoError(t, err)
			assert.IsType(t, usual, reporter, name)
		}
	}
}

func TestReporters_WriteErrors(t *testing.T) {
	for _, format := range formats {
		cfg := config.New()
		cfg.Output = format

		for _, content := range []Content{{}, mixedContent()} {
			var whole strings.Builder
			require.NoError(t, render(t, &whole, cfg, content))

			for _, free := range []int{0, whole.Len() / 2, whole.Len() - 1} {
				err := render(t, &smallDisk{free: free}, cfg, content)
				assert.ErrorIs(t, err, errDiskFull, "%s, %d", format, free)
			}
			disk := &smallDisk{free: whole.Len()}
			assert.NoError(t, render(t, disk, cfg, content), format)
		}
	}
}

func TestReporters_OutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report")
	require.NoError(
		t,
		os.WriteFile(path, []byte(strings.Repeat("old\n", 9999)), 0o600),
	)

	for _, format := range formats {
		cfg := config.New()
		cfg.Output = format
		cfg.OutputFile = path

		reporter, err := NewReporter(cfg)
		require.NoError(t, err, format)
		require.NoError(t, reporter.Report(Content{
			Findings: finding.Collection{privilegedWeb()},
		}), format)

		content, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(content), "privileged mode", format)
		assert.NotContains(t, string(content), "old", format)
		assert.NotContains(t, string(content), "\x1b", format)
	}
}

func TestReporters_OutputFileInMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "report")
	reporter, err := NewReporter(&config.Config{OutputFile: path})
	require.NoError(t, err)
	assert.ErrorContains(t, reporter.Report(Content{}), path)
}

func TestReporters_NameEveryFilter(t *testing.T) {
	filtered := Content{LeftOut: []Omission{
		{By: "--include-container db", Containers: new(1)},
		{By: "--exclude-container ci-*", Containers: new(0)},
		{By: "--cis 5.10", Findings: finding.Collection{
			rated("a", finding.SeverityCritical),
			rated("b", finding.SeverityMedium),
			rated("c", finding.SeverityMedium),
		}},
		{By: "--severity info,low"},
	}}

	for format, wanted := range map[string][]string{
		"terminal": {
			"Left out by --include-container db: 1 container\n",
			"Left out by --exclude-container ci-*: 0 containers\n",
			"Left out by --cis 5.10: 3 findings (1 CRITICAL, 2 MEDIUM)\n",
			"Left out by --severity info,low: 0 findings\n",
		},
		"json": {
			`"by": "--include-container db",` + "\n      " + `"containers": 1`,
			`"by": "--exclude-container ci-*",` + "\n      " + `"containers": 0`,
			`"by": "--cis 5.10",`, `"total": 3,`, `"CRITICAL": 1,`,
			`"by": "--severity info,low",`, `"by_severity": {}`,
		},
		"sarif": {
			`"Left out by --include-container db: 1 container"`,
			`"Left out by --exclude-container ci-*: 0 containers"`,
			`"Left out by --cis 5.10: 3 findings (1 CRITICAL, 2 MEDIUM)"`,
			`"Left out by --severity info,low: 0 findings"`,
		},
		"junit": {
			`name="Left out by --include-container db"`,
			`message="1 container"`,
			`name="Left out by --exclude-container ci-*"`,
			`message="0 containers"`,
			`name="Left out by --cis 5.10"`,
			`message="3 findings (1 CRITICAL, 2 MEDIUM)"`,
			`name="Left out by --severity info,low"`,
			`message="0 findings"`,
		},
	} {
		out := renderAs(t, format, filtered)
		for _, want := range wanted {
			assert.Contains(t, out, want, format)
		}
		assert.NotContains(t, out, "No security issues", format)
		assert.NotContains(t, out, "All security checks", format)
	}
}

func TestReporters_ListTheWorstFindings(t *testing.T) {
	content := Content{
		Findings: slices.Concat(
			finding.Collection{rated("mildest", finding.SeverityInfo)},
			slices.Repeat(
				finding.Collection{rated("common", finding.SeverityMedium)},
				config.MaxListedFindings,
			),
			finding.Collection{rated("worst", finding.SeverityCritical)},
		),
		LeftOut: []Omission{{By: "--cis 5.10"}},
	}

	for format, texts := range map[string]struct{ medium, missing string }{
		"terminal": {"[MEDIUM  ]", "2 findings (1 MEDIUM, 1 INFO)"},
		"json":     {`"severity": "MEDIUM"`, `"total": 2,`},
		"sarif":    {`"level": "warning"`, "2 findings (1 MEDIUM, 1 INFO)"},
		"junit":    {`type="MEDIUM"`, "2 findings (1 MEDIUM, 1 INFO)"},
	} {
		out := renderAs(t, format, content)
		for text, count := range map[string]int{
			texts.medium:                             config.MaxListedFindings - 1,
			texts.missing:                            1,
			"the limit of 25000 findings per report": 1,
			"--cis 5.10":                             1,
			"mildest":                                0,
		} {
			listed := strings.Count(out, text)
			assert.Equal(t, count, listed, "%s: %s", format, text)
		}
		assert.NotZero(t, strings.Count(out, "worst"), format)
	}
}

func TestSelectFormat_Colors(t *testing.T) {
	newReporter, err := selectFormat(config.New())
	require.NoError(t, err)
	usesColor := func(w io.Writer) bool {
		reporter, isTerminal := newReporter(w).(*TerminalReporter)
		return assert.True(t, isTerminal) && reporter.colored
	}

	terminal, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer func() { _ = terminal.Close() }()
	file, err := os.Create(filepath.Join(t.TempDir(), "report"))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	reader, pipe, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = errors.Join(reader.Close(), pipe.Close()) }()

	setEnvironment := func(noColor, term string) {
		t.Setenv("NO_COLOR", noColor)
		t.Setenv("TERM", term)
	}

	setEnvironment("", "xterm-256color")
	assert.True(t, usesColor(terminal))
	assert.False(t, usesColor(file))
	assert.False(t, usesColor(pipe))
	assert.False(t, usesColor(&strings.Builder{}))

	setEnvironment("1", "xterm-256color")
	assert.False(t, usesColor(terminal))
	setEnvironment("", "dumb")
	assert.False(t, usesColor(terminal))
}
