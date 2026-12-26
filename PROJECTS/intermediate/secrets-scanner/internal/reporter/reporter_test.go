/*
©AngelaMos | 2026
reporter_test.go

Tests for reporter/reporter.go, terminal.go, json.go, and sarif.go

Tests:
  New() factory returns correct types for terminal, json, sarif, and empty format
  New() rejects a format it does not know
  Terminal output contains findings count, rule IDs, file paths, HIBP status, entropy
  Terminal no-findings path shows "No secrets detected"
  Terminal findings start with the most severe and keep their order otherwise
  Terminal output has control characters from files and commits only as text
  Terminal context line masks every secret the scan found, not only its own
  Terminal masks a line once, however many findings are on it. Masking copies
    the line, so the memory a report allocates tells how often it was done
  Terminal shows each finding with its own line, also after a different one
  Failed HIBP lookups show in the terminal, JSON, and SARIF reports
  JSON output parses to jsonOutput with masked secrets and correct summary counts
  JSON no-findings path produces an empty findings array
  SARIF output validates version, driver name, rule IDs, locations, and severity level
  SARIF locations are URIs, with the characters escaped that mean something else
  SARIF no-findings path produces an empty results array, not null
  maskSecret truncation for short, medium, and long secrets
  maskSecret never shows more than half of a secret, whatever its length
  maskSecret stays short for a secret of any size
  truncateSHA produces an 8-character prefix
  truncateLine counts characters and never cuts one in half
  severityToSARIF maps Critical/High to error, Medium to warning, Low to note
*/

package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

func testResult() *types.ScanResult {
	return &types.ScanResult{
		Findings: []types.Finding{
			{ //nolint:gosec
				RuleID:      "aws-access-key-id",
				Description: "AWS Access Key ID",
				Severity:    types.SeverityCritical,
				Match:       `AKIAIOSFODNN7EXAMPLE`,
				Secret:      "AKIAIOSFODNN7EXAMPLE",
				FilePath:    "src/config.py",
				LineNumber:  42,
				LineContent: `aws_key = "AKIAIOSFODNN7EXAMPLE"`,
				CommitSHA:   "abc123def456",
				Author:      "dev@example.com",
				HIBPStatus:  types.HIBPBreached,
				BreachCount: 1500,
			},
			{ //nolint:gosec
				RuleID:      "generic-password",
				Description: "Password in Assignment",
				Severity:    types.SeverityHigh,
				Match:       `password = "xK9mP2vL5nQ8"`,
				Secret:      "xK9mP2vL5nQ8",
				Entropy:     4.12,
				FilePath:    "config.yaml",
				LineNumber:  10,
				LineContent: `password = "xK9mP2vL5nQ8"`,
				HIBPStatus:  types.HIBPClean,
			},
		},
		TotalFiles:    100,
		TotalRules:    50,
		TotalFindings: 2,
		HIBPChecked:   2,
		HIBPBreached:  1,
		Duration:      1500 * time.Millisecond,
	}
}

func TestNewReporter(t *testing.T) {
	t.Parallel()

	for format, want := range map[string]Reporter{
		"":         &Terminal{},
		"terminal": &Terminal{},
		"json":     &JSON{},
		"sarif":    &SARIF{},
	} {
		got, err := New(format)
		require.NoError(t, err)
		assert.IsType(t, want, got)
	}

	for _, format := range []string{"JSON", "jsn", "xml"} {
		got, err := New(format)
		require.Error(t, err)
		assert.Contains(t, err.Error(), format)
		assert.Nil(t, got)
	}
}

func TestTerminalReportWithFindings(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &Terminal{}
	err := r.Report(&buf, testResult())
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "2 secret(s) detected")
	assert.Contains(t, output, "aws-access-key-id")
	assert.Contains(t, output, "src/config.py")
	assert.Contains(t, output, "FOUND IN BREACHES")
	assert.Contains(t, output, "not found in breaches")
	assert.Contains(t, output, "4.12")
	assert.Contains(t, output, "abc123de")
}

func TestTerminalReportNoFindings(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &Terminal{}
	result := &types.ScanResult{
		TotalRules: 50,
		Duration:   500 * time.Millisecond,
	}
	err := r.Report(&buf, result)
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "No secrets detected")
}

func TestTerminalReportStartsWithTheMostSevere(t *testing.T) {
	t.Parallel()

	severities := []types.Severity{
		types.SeverityLow, types.SeverityCritical,
		types.SeverityMedium, types.SeverityHigh,
	}
	var findings []types.Finding
	want := make([]string, 0, 40)
	for i := range cap(want) {
		findings = append(findings, types.Finding{
			FilePath: fmt.Sprintf("%02d.py", i),
			Severity: severities[i%len(severities)],
		})
	}
	for _, offset := range []int{1, 3, 2, 0} {
		for i := offset; i < cap(want); i += len(severities) {
			want = append(want, findings[i].FilePath)
		}
	}

	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(
		&buf, &types.ScanResult{Findings: findings},
	))
	got := regexp.MustCompile(`\d\d\.py`).FindAllString(buf.String(), -1)
	assert.Equal(t, want, got)
}

func TestTerminalReportWritesControlCharactersAsText(t *testing.T) {
	t.Parallel()

	const (
		erase   = "\x1b[9A\r\x1b[0J"
		visible = `\x1b[9A\r\x1b[0J`
	)
	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(&buf, &types.ScanResult{
		Findings: []types.Finding{{
			FilePath:    "config" + erase + ".py",
			LineNumber:  1,
			Secret:      erase + strings.Repeat("aB3dE6gH", 3),
			LineContent: "key = 1 # " + erase + "No secrets detected",
			CommitSHA:   "abc123def456",
			Author:      "mallory" + erase + "@corp.test",
		}},
	}))

	output := buf.String()
	for _, sequence := range []string{"\x1b[9A", "\x1b[0J", "\r"} {
		assert.NotContains(t, output, sequence)
	}
	assert.Contains(t, output, "config"+visible+".py:1")
	assert.Contains(t, output, "mallory"+visible+"@corp.test")
	assert.Contains(t, output, `\x1b[9A\r\x1b*****`)
	assert.Contains(t, output, "# "+visible+"No secrets detected")
}

func TestTerminalContextHidesEveryKnownSecret(t *testing.T) {
	t.Parallel()

	const (
		awsKey   = "AKIAZ7Q2X9W4K1M8N5T3"
		password = "Zk3vQ9xLm2Rt7Yb8"
		dbURL    = "postgres://app:" + password + "@db.acme.io/app"
	)
	finding := func(file, secret, line string) types.Finding {
		return types.Finding{
			RuleID: "r", FilePath: file, LineNumber: 1,
			Secret: secret, LineContent: line,
		}
	}

	tests := map[string]struct {
		findings []types.Finding
		want     string
	}{
		"its own secret": {
			findings: []types.Finding{
				finding("a.py", awsKey, `key = "`+awsKey+`"`),
			},
			want: `key = "AKIA************N5T3"`,
		},
		"a second secret on the line": {
			findings: []types.Finding{
				finding("a.py", awsKey, awsKey+" / "+password),
				finding("a.py", password, awsKey+" / "+password),
			},
			want: "AKIA************N5T3 / Zk3v********7Yb8",
		},
		"a secret reported for another file": {
			findings: []types.Finding{
				finding("a.py", password, password),
				finding("b.py", awsKey, awsKey+" login "+password),
			},
			want: "AKIA************N5T3 login Zk3v********7Yb8",
		},
		"a secret inside a longer one": {
			findings: []types.Finding{
				finding("a.py", password, dbURL),
				finding("a.py", dbURL, dbURL),
			},
			want: "Context:  postgr",
		},
		"a secret that starts like a longer one": {
			findings: []types.Finding{
				finding("a.py", password, password),
				finding("a.py", password+awsKey, password+awsKey),
			},
			want: "Zk3vQ9************************M8N5T3",
		},
		"a secret past the truncation limit": {
			findings: []types.Finding{
				finding("a.py", password, strings.Repeat("x", 90)+password),
			},
			want: strings.Repeat("x", 90) + "Zk3v***...",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			require.NoError(t, (&Terminal{}).Report(
				&buf, &types.ScanResult{Findings: tc.findings},
			))

			output := buf.String()
			assert.Contains(t, output, tc.want)
			assert.NotContains(t, output, awsKey)
			assert.NotContains(t, output, password)
			assert.NotContains(t, output, password[:7])
		})
	}
}

func TestTerminalReportMasksALineOnceForAllItsFindings(t *testing.T) {
	const count = 1000
	findings := make([]types.Finding, count)
	secrets := make([]string, count)
	for i := range findings {
		secrets[i] = fmt.Sprintf("ghp_%036d", i)
	}
	line := `{"tokens": ["` + strings.Join(secrets, `", "`) + `"]}`
	for i, secret := range secrets {
		findings[i] = types.Finding{Secret: secret, LineContent: line}
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	require.NoError(t, (&Terminal{}).Report(
		io.Discard, &types.ScanResult{Findings: findings},
	))
	runtime.ReadMemStats(&after)

	onceForEachFinding := uint64(count * len(line))
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, onceForEachFinding)
}

func TestTerminalReportShowsTheLineOfEachFinding(t *testing.T) {
	t.Parallel()

	lines := []string{"a = 1", "a = 1", "b = 2", "a = 1", ""}
	findings := make([]types.Finding, len(lines))
	for i, line := range lines {
		findings[i] = types.Finding{Secret: "s", LineContent: line}
	}

	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(
		&buf, &types.ScanResult{Findings: findings},
	))
	got := regexp.MustCompile(`Context:  (.+)`).
		FindAllStringSubmatch(buf.String(), -1)
	require.Len(t, got, 4)
	for i, match := range got {
		assert.Equal(t, lines[i], match[1])
	}
}

func TestReportsShowFailedHIBPLookups(t *testing.T) {
	t.Parallel()

	result := testResult()
	result.Findings[0].HIBPStatus = types.HIBPError
	result.Findings[0].BreachCount = 0
	result.HIBPChecked = 1
	result.HIBPBreached = 0
	result.HIBPFailed = 1

	var terminal, jsonOut, sarif bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(&terminal, result))
	require.NoError(t, (&JSON{}).Report(&jsonOut, result))
	require.NoError(t, (&SARIF{}).Report(&sarif, result))

	assert.Contains(t, terminal.String(), "1 checked, 0 breached, 1 failed")
	assert.Contains(t, terminal.String(), "lookup failed")

	var report jsonOutput
	require.NoError(t, json.Unmarshal(jsonOut.Bytes(), &report))
	assert.Equal(t, "error", report.Findings[0].HIBPStatus)
	assert.Equal(t, 1, report.Summary.HIBPChecked)
	assert.Equal(t, 1, report.Summary.HIBPFailed)

	var log sarifLog
	require.NoError(t, json.Unmarshal(sarif.Bytes(), &log))
	assert.Equal(t, true, log.Runs[0].Results[0].Properties["hibp_failed"])
	assert.NotContains(t, log.Runs[0].Results[1].Properties, "hibp_failed")
}

func TestJSONReport(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &JSON{}
	err := r.Report(&buf, testResult())
	require.NoError(t, err)

	var output jsonOutput
	require.NoError(t, json.Unmarshal(buf.Bytes(), &output))

	assert.Len(t, output.Findings, 2)
	assert.Equal(t, "aws-access-key-id", output.Findings[0].RuleID)
	assert.Equal(t, "CRITICAL", output.Findings[0].Severity)
	assert.NotContains(t, output.Findings[0].Secret, "AKIAIOSFODNN7EXAMPLE")
	assert.Equal(t, 100, output.Summary.TotalFiles)
	assert.Equal(t, 2, output.Summary.TotalFindings)
	assert.Equal(t, 50, output.Summary.TotalRules)
}

func TestJSONReportNoFindings(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &JSON{}
	result := &types.ScanResult{TotalRules: 50}
	err := r.Report(&buf, result)
	require.NoError(t, err)

	var output jsonOutput
	require.NoError(t, json.Unmarshal(buf.Bytes(), &output))
	assert.Empty(t, output.Findings)
}

func TestMachineReadableReportsKeepMarkupCharacters(t *testing.T) {
	t.Parallel()
	for name, r := range map[string]Reporter{
		"json": &JSON{}, "sarif": &SARIF{},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := testResult()
			result.Findings[0].Description = "Key <id> & secret"

			var buf bytes.Buffer
			require.NoError(t, r.Report(&buf, result))
			assert.Contains(t, buf.String(), "Key <id> & secret")
		})
	}
}

func TestSARIFReport(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &SARIF{}
	err := r.Report(&buf, testResult())
	require.NoError(t, err)

	var log sarifLog
	require.NoError(t, json.Unmarshal(buf.Bytes(), &log))

	assert.Equal(t, "2.1.0", log.Version)
	require.Len(t, log.Runs, 1)

	run := log.Runs[0]
	assert.Equal(t, "portia", run.Tool.Driver.Name)
	assert.Len(t, run.Results, 2)

	assert.Equal(t, "aws-access-key-id", run.Results[0].RuleID)
	assert.Equal(t, "error", run.Results[0].Level)
	assert.Equal(t,
		"src/config.py",
		run.Results[0].Locations[0].PhysicalLocation.
			ArtifactLocation.URI,
	)
	assert.Equal(t,
		42,
		run.Results[0].Locations[0].PhysicalLocation.Region.StartLine,
	)
}

func TestSARIFLocationsAreURIs(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		"src/config.py": "src/config.py",
		"my dir/a b.py": "my%20dir/a%20b.py",
		"c#1.py":        "c%231.py",
		"q?.py":         "q%3F.py",
		"100%.py":       "100%25.py",
		"x:y.py":        "./x:y.py",
		"clé.py":        "cl%C3%A9.py",
		"Icon\r":        "Icon%0D",
	} {
		var buf bytes.Buffer
		require.NoError(t, (&SARIF{}).Report(&buf, &types.ScanResult{
			Findings: []types.Finding{{FilePath: path, LineNumber: 1}},
		}))

		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		assert.Equal(t, want, log.Runs[0].Results[0].Locations[0].
			PhysicalLocation.ArtifactLocation.URI)
	}
}

func TestSARIFReportNoFindings(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &SARIF{}
	result := &types.ScanResult{TotalRules: 50}
	err := r.Report(&buf, result)
	require.NoError(t, err)

	var log struct {
		Runs []map[string]json.RawMessage `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
	require.Len(t, log.Runs, 1)
	assert.JSONEq(t, "[]", string(log.Runs[0]["results"]))
}

func TestMaskSecret(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		input string
		want  string
	}{
		"short secret": {
			input: "abc",
			want:  "***",
		},
		"medium secret": {
			input: "AKIAIOSFODNN7EXA",
			want:  "AKIA********7EXA",
		},
		"long secret": { //nolint:gosec
			input: "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
			want:  "sk_liv********************zdp7dc",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := maskSecret(tc.input)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMaskSecretHidesAtLeastHalfOfAnySecret(t *testing.T) {
	t.Parallel()

	alphabets := map[string]string{
		"ascii":    "aB3dE6gH9",
		"cyrillic": "пАрОль7Ш2",
	}
	for name, alphabet := range alphabets {
		secret := []rune(strings.Repeat(alphabet, 12))
		for length := 1; length <= len(secret); length++ {
			masked := maskSecret(string(secret[:length]))
			visible := strings.ReplaceAll(masked, "*", "")

			require.True(t, utf8.ValidString(masked), "%s %d", name, length)
			require.LessOrEqual(t,
				2*utf8.RuneCountInString(visible), length,
				"%s secret of %d characters: %s", name, length, masked)
		}
	}
}

func TestMaskSecretStaysShortForLongSecrets(t *testing.T) {
	t.Parallel()

	masked := maskSecret(strings.Repeat("aB3dE6gH", 40_000))
	assert.Less(t, len(masked), 80)
}

func TestTruncateSHA(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "abc123de", truncateSHA("abc123def456"))
	assert.Equal(t, "short", truncateSHA("short"))
}

func TestTruncateLine(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		line string
		want string
	}{
		"surrounding blanks": {"\t a = 1 ", "a = 1"},
		"as long as allowed": {"éàüéàüéàüé", "éàüéàüéàüé"},
		"one too long":       {"éàüéàüéàüéà", "éàüéàüé..."},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, truncateLine(tc.line, 10))
		})
	}
}

func TestSeverityToSARIF(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "error", severityToSARIF(types.SeverityCritical))
	assert.Equal(t, "error", severityToSARIF(types.SeverityHigh))
	assert.Equal(t, "warning", severityToSARIF(types.SeverityMedium))
	assert.Equal(t, "note", severityToSARIF(types.SeverityLow))
}
