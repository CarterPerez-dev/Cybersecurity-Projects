/*
©AngelaMos | 2026
reporter_test.go

Tests: where reports go, whatever their format

Tests:
  TestNewReporter_LeavesPreviousReport - the output file is not opened
until there is a report
  TestReporters_WriteErrors - a report that was not written is an error
  TestReporters_OutputFile - the file has the report and nothing else

Connects to:
  reporter.go - under test
*/

package report

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var (
	errDiskFull = errors.New("no space left on device")
	formats     = []string{"terminal", "json", "sarif", "junit"}
)

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) {
	return 0, errDiskFull
}

func render(
	t *testing.T,
	w io.Writer,
	cfg *config.Config,
	findings ...*finding.Finding,
) error {
	t.Helper()

	newReporter, err := selectFormat(cfg)
	require.NoError(t, err)
	return newReporter(w).Report(findings, nil)
}

func privilegedWeb() *finding.Finding {
	return finding.New(
		"CIS-5.5",
		"Service 'web' runs in privileged mode",
		finding.SeverityCritical,
		finding.Target{Type: finding.TargetCompose, Name: "compose.yml"},
	)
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

func TestReporters_WriteErrors(t *testing.T) {
	for _, format := range formats {
		cfg := config.New()
		cfg.Output = format

		assert.ErrorIs(t, render(t, fullDisk{}, cfg), errDiskFull, format)
		assert.ErrorIs(
			t,
			render(t, fullDisk{}, cfg, privilegedWeb()),
			errDiskFull,
			format,
		)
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
		require.NoError(
			t,
			reporter.Report(finding.Collection{privilegedWeb()}, nil),
			format,
		)

		content, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(content), "privileged mode", format)
		assert.NotContains(t, string(content), "old", format)
		assert.NotContains(t, string(content), "\x1b", format)
	}
}
