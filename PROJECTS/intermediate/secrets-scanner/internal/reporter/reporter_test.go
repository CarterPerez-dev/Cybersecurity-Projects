/*
©AngelaMos | 2026
reporter_test.go

Tests for reporter/reporter.go, terminal.go, json.go, sarif.go, and mask.go

Tests:
  New() factory returns correct types for terminal, json, sarif, and empty format
  New() rejects a format it does not know
  Terminal output contains findings count, rule IDs, file paths, HIBP status, entropy
  Terminal no-findings path shows "No secrets detected"
  Terminal findings start with the most severe and keep their order otherwise
  Terminal output has control characters from files and commits only as text
  Terminal context line masks every secret the scan found, not only its own
  Terminal and JSON reports show nothing of a short secret that another one
    overlaps, starts with, or ends with
  Terminal masks a line once, however many findings are on it. Masking copies
    the line, so the memory a report allocates tells how often it was done
  Terminal shows each finding with its own line, also after a different one
  Failed HIBP lookups show in the terminal, JSON, and SARIF reports
  SARIF properties say whether a password was breached, not breached, or could
    not be checked, and nothing about a finding that was not looked up
  JSON and SARIF reports repeat the warnings of a scan. The terminal report
    counts them and limits "No secrets detected" to what was scanned. Without
    warnings, none of them mentions any
  JSON output parses to jsonOutput with masked secrets and correct summary counts
  JSON no-findings path produces an empty findings array
  SARIF output validates version, driver name, rule IDs, locations, and severity level
  SARIF locations are URIs, with the characters escaped that mean something else
  SARIF no-findings path produces an empty results array, not null
  A mask shows nothing of a short secret, and the edges of a longer one
  With several secrets in a text, a letter is hidden if any of them hides it, and
    the rest of the text stays as it is
  A short text in front of a second parameter is hidden completely, because it can
    be the password on its own
  A mask never shows more than half of a secret, whatever its length
  A mask stays short for a secret of any size
  The time to mask a line does not grow with the square of the number of secrets
    that start with the same characters, as all tokens of a provider can
  truncateSHA produces an 8-character prefix
  severityToSARIF maps Critical/High to error, Medium to warning, Low to note
*/

package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/ui"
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
		secret  = erase + "aB3dE6gHaB3dE6gHaB3dE6gH"
	)
	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(&buf, &types.ScanResult{
		Findings: []types.Finding{{
			FilePath:    "config" + erase + ".py",
			LineNumber:  1,
			SecretType:  types.SecretTypeToken,
			Secret:      secret,
			LineContent: "key = \r\x1b" + secret,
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
	assert.Contains(t, output, `Secret:   \x1b[9A\r\x1b*****`)
	assert.Contains(t, output, `Context:  key = \r\x1b\x1b[9A\r\x1b*****`)
}

func TestTerminalContextHidesEveryKnownSecret(t *testing.T) {
	t.Parallel()

	const (
		awsKey = "AKIAZ7Q2X9W4K1M8N5T3"
		token  = "Zk3vQ9xLm2Rt7Yb8"
		dbURL  = "postgres://app:" + token + "@db.acme.io/app"
	)
	finding := func(file, secret, line string) types.Finding {
		return types.Finding{
			RuleID: "r", FilePath: file, LineNumber: 1,
			SecretType: types.SecretTypeToken,
			Secret:     secret, LineContent: line,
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
			want: `key = "AKIA************N5T3...`,
		},
		"a second secret on the line": {
			findings: []types.Finding{
				finding("a.py", awsKey, awsKey+":"+token),
				finding("a.py", token, awsKey+":"+token),
			},
			want: "AKIA************N5T3:Zk3v********7Yb8",
		},
		"a secret reported for another file": {
			findings: []types.Finding{
				finding("a.py", token, token),
				finding("b.py", awsKey, token+":"+awsKey),
			},
			want: "Zk3v********7Yb8:AKIA************N5T3",
		},
		"a secret inside a longer one": {
			findings: []types.Finding{
				finding("a.py", token, dbURL),
				finding("a.py", dbURL, dbURL),
			},
			want: "Context:  postgr",
		},
		"a secret that starts like a longer one": {
			findings: []types.Finding{
				finding("a.py", token, token),
				finding("a.py", token+awsKey, token+awsKey),
			},
			want: "Zk3v**************************M8N5T3",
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
			assert.NotContains(t, output, token)
			assert.NotContains(t, output, token[:7])
		})
	}
}

func TestReportsShowNothingOfAPassword(t *testing.T) {
	t.Parallel()

	const token = "ghp_aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3b"
	for _, length := range []int{8, 15, 16, 23, 24, 60} {
		password := strings.Repeat("Winter-2024!", 5)[:length]
		line := "deploy --password " + password + "} --token " + token
		alsoToken := types.Finding{
			Secret: password, SecretType: types.SecretTypeToken,
			LineContent: line,
		}
		result := &types.ScanResult{Findings: []types.Finding{
			alsoToken,
			{
				Secret: password, Match: "password " + password,
				LineContent: line,
			},
			alsoToken,
			{
				Secret: token, SecretType: types.SecretTypeToken,
				LineContent: line,
			},
		}}

		for format, shown := range map[Reporter]string{
			&Terminal{}: "...--password " +
				strings.Repeat("*", min(length, maxStars)) + "...\n",
			&JSON{}: `"secret": "` +
				strings.Repeat("*", min(length, maxStars)) + `"`,
		} {
			var buf bytes.Buffer
			require.NoError(t, format.Report(&buf, result))
			assert.Contains(t, buf.String(), shown)
			assert.NotContains(t, buf.String(), password[:3])
			assert.NotContains(t, buf.String(), password[length-3:])
			assert.NotContains(t, buf.String(), "--token")
		}
	}
}

func contextsOf(t *testing.T, line string, findings ...types.Finding) []string {
	t.Helper()
	for i := range findings {
		if findings[i].LineContent == "" {
			findings[i].LineContent = line
		}
	}
	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(
		&buf, &types.ScanResult{Findings: findings},
	))
	var contexts []string
	for _, match := range regexp.MustCompile(`Context:  (.+)`).
		FindAllStringSubmatch(buf.String(), -1) {
		contexts = append(contexts, match[1])
	}
	return contexts
}

func TestAReportOnlyShowsTheNameInFrontOfTheFirstPassword(t *testing.T) {
	t.Parallel()

	const stars = "***********"
	for line, want := range map[string]string{
		"Winter2024!":                                  stars,
		"\t  \"Winter2024!\"":                          "..." + stars + "...",
		"DB_PASSWORD=Winter2024!":                      "DB_PASSWORD=" + stars,
		"  password : Winter2024! \t":                  "password : " + stars,
		`$db.pass-word = "Winter2024!"`:                `$db.pass-word = "` + stars + "...",
		"export PASSWORD='Winter2024!'":                "...PASSWORD='" + stars + "...",
		"DB_PASSWORD=Winter2024!'!":                    "DB_PASSWORD=" + stars + "...",
		"X: ${DB_PASSWORD:-Winter2024!}":               "...DB_PASSWORD:-" + stars + "...",
		"новый пароль: Winter2024! # пароль":           "...пароль: " + stars + "...",
		`"Rain-2023", password="Winter2024!"`:          `...password="` + stars + "...",
		"a=Winter2024! b=Rain-2023 c=Autumn2023!":      "a=" + stars + "...",
		"a=Autumn2023! b=Rain-2023 c=Winter2024!":      "a=" + stars + "...",
		"a=Winter2024!Autumn2023! b=Rain-2023":         "a=" + stars + stars + "...",
		strings.Repeat("x", 99) + "=Winter2024!":       strings.Repeat("x", 99) + "=" + stars,
		strings.Repeat("x", 100) + "=Winter2024!":      "...=" + stars,
		"a" + strings.Repeat(" ", 100) + "Winter2024!": "..." + stars,
	} {
		contexts := contextsOf(t, line,
			types.Finding{Secret: "Winter2024!"},
			types.Finding{Secret: "Autumn2023!"},
		)
		assert.Equal(t, []string{want, want}, contexts, line)
	}
}

func TestAReportShowsAWordWithoutASignOnlyIfTheRuleWentByIt(t *testing.T) {
	t.Parallel()

	const stars = "***********"
	for _, tc := range []struct{ line, match, want string }{
		{
			`mysql -pRain2023} --password "Winter2024!"`,
			`password "Winter2024!"`, `...--password "` + stars + "...",
		},
		{
			`login("Winter2024!", "Rain-2023")`,
			`login("Winter2024!`, `login("` + stars + "...",
		},
		{"mysql -pWinter2024!", "mysql -pWinter2024!", "...-p" + stars},
		{"Rain-2023 Winter2024!", "Winter2024!", "..." + stars},
		{"Rain-2023 Winter2024!", " Winter2024!", "..." + stars},
		{
			`<password old="Rain-2023">Winter2024!</password>`,
			`password old="Rain-2023">Winter2024!`, "..." + stars + "...",
		},
		{
			"Rain-2023 Winter2024! password Winter2024!",
			"password Winter2024!", "..." + stars + "...",
		},
	} {
		contexts := contextsOf(t, tc.line,
			types.Finding{Secret: "Winter2024!", Match: tc.match},
		)
		assert.Equal(t, []string{tc.want}, contexts, tc.line)
	}

	assert.Empty(t, contextsOf(t, `sed 's/.*\(Winter\)/PASSWORD=\12024!/' x`,
		types.Finding{Secret: "Winter2024!", Match: "PASSWORD=Winter2024!"}))

	const key = "AKIAZ7Q2X9W4K1M8N5T3"
	assert.Equal(t, []string{"password " + stars, "..." + stars + "..."},
		contextsOf(t, "Rain-2023 Winter2024! key="+key,
			types.Finding{
				Secret: "Winter2024!", Match: "password Winter2024!",
				LineContent: "password Winter2024!",
			},
			types.Finding{
				Secret: key, Match: key, SecretType: types.SecretTypeAPIKey,
			},
		))
}

func TestAReportOnlyShowsTheNameInFrontOfAKey(t *testing.T) {
	t.Parallel()

	const (
		key, token = "AKIAZ7Q2X9W4K1M8N5T3", "Zk3vQ9xLm2Rt7Yb8"

		maskedKey, maskedToken = "AKIA************N5T3", "Zk3v********7Yb8"
	)
	for line, want := range map[string][]string{
		"id=" + key + ` pw=Rain-2023 --token "` + token + `"`: {
			"id=" + maskedKey + "...", `...--token "` + maskedToken + "...",
		},
		"id=" + key + " password=Winter2024! token=" + token: {
			"id=" + maskedKey + "...", "...password=***********...",
		},
		"password=Winter2024! id=" + key + " token=" + token: {
			"password=***********...", "password=***********...",
		},
	} {
		contexts := contextsOf(t, line,
			types.Finding{
				Secret: key, Match: key, SecretType: types.SecretTypeAPIKey,
			},
			types.Finding{
				Secret: token, Match: `token "` + token,
				SecretType: types.SecretTypeToken,
			},
			types.Finding{Secret: "Winter2024!"},
		)
		assert.Equal(t, want, contexts[:len(want)], line)
	}

	for _, secretType := range []types.SecretType{
		types.SecretTypeAPIKey, types.SecretTypeGenericHighEntropy,
	} {
		for front, want := range map[string]string{
			"KEY=": "KEY=", `x["key"] = "`: `...key"] = "`, "'key' => '": "...key' => '",
			"key := `": "key := `", `"key": "`: `...key": "`,
			"${API_KEY:-":            "...API_KEY:-",
			`("bob", "Rain2023"), "`: "...", "Rain2023 ": "...", "Rain2023/": "...",
			"Authorization: Bearer ": "...", `["`: "...", "": "",
		} {
			contexts := contextsOf(t, front+key, types.Finding{
				Secret: key, Match: key, SecretType: secretType,
			})
			assert.Equal(t, []string{want + maskedKey}, contexts, front)
		}
	}
}

func TestReportsHideWhatElseThePasswordCanBe(t *testing.T) {
	t.Parallel()

	const line = "PASSWORD=Winter2024!} NOTE=Winter2024 TOKEN=1"
	result := &types.ScanResult{Findings: []types.Finding{{
		Secret:      "Winter2024!",
		OrSecrets:   []string{"Winter2024!}", "Winter2024"},
		LineContent: line,
	}}}
	var buf bytes.Buffer
	require.NoError(t, (&Terminal{}).Report(&buf, result))
	assert.Contains(t, buf.String(), "PASSWORD=************...\n")
}

func TestReportsHideASecretThatAnotherOneOverlaps(t *testing.T) {
	t.Parallel()

	const (
		password = "Zk3vQ9@Lm2Rt7Y"
		line     = `url = "db://h:1433;user=sa;password=` + password +
			`;timeout=30;app=web"`
	)
	for name, other := range map[string]string{
		"from the left":  "1433;user=sa;password=Zk3vQ9",
		"from the right": "@Lm2Rt7Y;timeout=30;app=web",
		"up to its end":  "db://h:1433;user=sa;password=" + password,
		"from its start": password + ";timeout=30;app=web",
		"in the middle":  "3vQ9@Lm2",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := &types.ScanResult{Findings: []types.Finding{
				{Secret: other, LineContent: line},
				{Secret: password, LineContent: line},
			}}
			for format, r := range map[string]Reporter{
				"terminal": &Terminal{}, "json": &JSON{},
			} {
				var buf bytes.Buffer
				require.NoError(t, r.Report(&buf, result))
				for i := range len(password) - 2 {
					assert.NotContains(t, buf.String(), password[i:i+3], format)
				}
			}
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

	lines := []string{"a = *", "a = *", "b = *", "a = *", ""}
	findings := make([]types.Finding, len(lines))
	for i, line := range lines {
		findings[i] = types.Finding{
			Secret: "1", LineContent: strings.ReplaceAll(line, "*", "1"),
		}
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

func TestSARIFReportTellsNotBreachedFromNotLookedUp(t *testing.T) {
	t.Parallel()

	for status, want := range map[types.HIBPStatus]map[string]any{
		types.HIBPBreached: {
			"hibp_breached": true, "breach_count": float64(7),
		},
		types.HIBPClean:     {"hibp_breached": false},
		types.HIBPError:     {"hibp_failed": true},
		types.HIBPSkipped:   nil,
		types.HIBPUnchecked: nil,
	} {
		finding := types.Finding{HIBPStatus: status}
		if status == types.HIBPBreached {
			finding.BreachCount = 7
		}

		var buf bytes.Buffer
		require.NoError(t, (&SARIF{}).Report(&buf, &types.ScanResult{
			Findings: []types.Finding{finding},
		}))
		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		assert.Equal(t, want, log.Runs[0].Results[0].Properties, status)
	}
}

func TestReportsRepeatTheWarnings(t *testing.T) {
	t.Parallel()

	report := func(r Reporter, warnings ...string) string {
		var buf bytes.Buffer
		result := &types.ScanResult{Warnings: warnings}
		require.NoError(t, r.Report(&buf, result))
		return buf.String()
	}
	warnings := []string{
		"not scanned: open a\x1b.py: permission denied",
		"not scanned: 1 binary file(s): b.db",
	}

	var jsonOut jsonOutput
	require.NoError(t, json.Unmarshal(
		[]byte(report(&JSON{}, warnings...)), &jsonOut,
	))
	assert.Equal(t, warnings, jsonOut.Warnings)

	var log sarifLog
	require.NoError(t, json.Unmarshal(
		[]byte(report(&SARIF{}, warnings...)), &log,
	))
	require.Len(t, log.Runs[0].Invocations, 1)
	invocation := log.Runs[0].Invocations[0]
	assert.True(t, invocation.ExecutionSuccessful)
	require.Len(t, invocation.Notifications, 2)
	for i, notification := range invocation.Notifications {
		assert.Equal(t, warnings[i], notification.Message.Text)
		assert.Equal(t, "warning", notification.Level)
	}

	terminal := report(&Terminal{}, warnings...)
	assert.Contains(t, terminal,
		ui.Warning+" No secrets detected in what was scanned\n")
	assert.Contains(t, terminal, "Warnings: 2\n")

	assert.NotContains(t, report(&JSON{}), "warnings")
	assert.NotContains(t, report(&SARIF{}), "invocations")
	terminal = report(&Terminal{})
	assert.Contains(t, terminal, ui.Check+" No secrets detected\n")
	assert.NotContains(t, terminal, "Warnings")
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

func maskOf(secret string) string {
	f := types.Finding{
		SecretType: types.SecretTypeToken,
		Secret:     secret, LineContent: "key = " + secret,
	}
	return newMasker([]types.Finding{f}).secret(&f)
}

func TestMask(t *testing.T) {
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
			assert.Equal(t, tc.want, maskOf(tc.input))
		})
	}
}

func TestMaskHidesWhatAnySecretHides(t *testing.T) {
	t.Parallel()

	const samples, letters = 300, 90
	rng := rand.New(rand.NewPCG(1, 2))
	for range samples {
		text := make([]rune, letters)
		for i, letter := range rng.Perm(letters) {
			text[i] = 'Ա' + rune(letter)
			if letter%2 == 0 {
				text[i] = 'A' + rune(letter/2)
			}
		}

		var findings []types.Finding
		hidden := make(map[rune]bool)
		for range 1 + rng.IntN(5) {
			start := rng.IntN(letters)
			secret := text[start : start+1+rng.IntN(letters-start)]
			findings = append(findings, types.Finding{
				SecretType: types.SecretTypeToken,
				Secret:     string(secret), LineContent: string(text),
			})
			visible := 0
			if len(secret) >= edgeFrom {
				visible = edge
			}
			if len(secret) >= wideEdgeFrom {
				visible = wideEdge
			}
			for _, letter := range secret[visible : len(secret)-visible] {
				hidden[letter] = true
			}
		}

		assertMasked := func(original, shown string) {
			for _, letter := range original {
				isShown := strings.ContainsRune(shown, letter)
				require.NotEqual(t, hidden[letter], isShown, "%c", letter)
			}
		}
		m := newMasker(findings)
		line := m.mask(string(text))
		assertMasked(string(text), line.show(0, len(line.text)))
		for _, f := range findings {
			assertMasked(f.Secret, m.secret(&f))
		}
	}
}

func TestMaskHidesWhatStandsInFrontOfAParameter(t *testing.T) {
	t.Parallel()

	for secret, want := range map[string]string{
		"root123&ssl-mode=REQUIRED":      strings.Repeat("*", 25),
		"Secretword1,auth.database=shop": strings.Repeat("*", 30),
		"root123;Initial Catalog=app":    strings.Repeat("*", 27),
		"Rain,2024;x&useUnicode=true":    strings.Repeat("*", 27),
		"Winter2024!&&make":              strings.Repeat("*", 17),
		"Zk3vQ9xLm2Rt&7Yb8Nc4Wd6Hf":      "Zk3vQ9*************4Wd6Hf",
	} {
		assert.Equal(t, want, maskOf(secret), secret)
	}
}

func TestMaskHidesTheEndOfWhatCanEndInAPassword(t *testing.T) {
	t.Parallel()

	for secret, want := range map[string]string{
		"postgres://postgres:Winter2024!@db": "postgr" +
			strings.Repeat("*", 28),
		"mongodb://app:Zk3v@db/app?tlsPassword=s3cret(w0rd)9": "mongod" +
			strings.Repeat("*", maxStars),
		"db://u:s3cret-w0rd":           "db" + strings.Repeat("*", 16),
		"s3cret://x9":                  strings.Repeat("*", 11),
		"aB3dE6gH9jK2mN5pQ8rS&pin=123": "aB3dE6" + strings.Repeat("*", 22),
		"bob@db.acme.io:Winter2024!":   "bob@db" + strings.Repeat("*", 20),
		"bob-smith:Winter2024!":        "bob-" + strings.Repeat("*", 17),
		"bot:1234:aB3dE6gH9jK2mN5p":    "bot:12" + strings.Repeat("*", 13) + "K2mN5p",
	} {
		assert.Equal(t, want, maskOf(secret), secret)
	}
}

func TestMaskHidesAtLeastHalfOfAnySecret(t *testing.T) {
	t.Parallel()

	alphabets := map[string]string{
		"ascii":    "aB3dE6gH9",
		"cyrillic": "пАрОль7Ш2",
	}
	for name, alphabet := range alphabets {
		secret := []rune(strings.Repeat(alphabet, 12))
		for length := 1; length <= len(secret); length++ {
			masked := maskOf(string(secret[:length]))
			visible := strings.ReplaceAll(masked, "*", "")

			require.True(t, utf8.ValidString(masked), "%s %d", name, length)
			require.LessOrEqual(t,
				2*utf8.RuneCountInString(visible), length,
				"%s secret of %d characters: %s", name, length, masked)
		}
	}
}

func TestMaskStaysShortForLongSecrets(t *testing.T) {
	t.Parallel()

	masked := maskOf(strings.Repeat("aB3dE6gH", 40_000))
	assert.Less(t, len(masked), 80)
}

func TestMaskTakesNoLongerForSecretsWithTheSameStart(t *testing.T) {
	t.Parallel()

	const count, limit = 100_000, time.Minute
	keys := make([]types.Finding, count)
	var line strings.Builder
	for i := range keys {
		keys[i].SecretType = types.SecretTypeToken
		keys[i].Secret = fmt.Sprintf("ghp_%036d", i)
		line.WriteString(keys[i].Secret + " ")
	}
	password := types.Finding{Secret: strings.Repeat("Winter2024!", count/2)}
	blanks := strings.Repeat(" ", 5_000_000)

	url := types.Finding{Secret: "postgres://" + line.String()}
	otherText := line.String() + "#"

	for _, tc := range []struct {
		lines    []string
		findings []types.Finding
		shown    int
	}{
		{[]string{line.String()}, keys, count},
		{[]string{blanks + line.String() + blanks}, keys, count},
		{[]string{line.String(), otherText}, keys, count},
		{[]string{password.Secret + " " + line.String()}, append(keys, password), 0},
		{[]string{url.Secret}, append(keys, url), 0},
	} {
		masked := make(chan int)
		go func() {
			m := newMasker(tc.findings)
			shown := 0
			for i, f := range tc.findings {
				f.LineContent = tc.lines[i%len(tc.lines)]
				shown += strings.Count(m.context(&f), "ghp_00**")
			}
			masked <- shown
		}()
		select {
		case shown := <-masked:
			assert.Equal(t, tc.shown, shown)
		case <-time.After(limit):
			t.Fatalf("still masking after %s", limit)
		}
	}
}

func TestMaskerOnlyKeepsTheTextsOfOnePlace(t *testing.T) {
	t.Parallel()

	finding := func(file string, line int, text string) types.Finding {
		return types.Finding{
			FilePath: file, LineNumber: line, LineContent: text,
			Secret: "Kx9mP2vL5nQ8",
		}
	}
	m := newMasker([]types.Finding{finding("a", 1, "")})
	for _, tc := range []struct {
		finding types.Finding
		kept    int
	}{
		{finding("a", 1, "x=Kx9mP2vL5nQ8"), 1},
		{finding("a", 1, "y=Kx9mP2vL5nQ8"), 2},
		{finding("a", 1, "x=Kx9mP2vL5nQ8"), 2},
		{finding("a", 2, "z=Kx9mP2vL5nQ8"), 1},
		{finding("b", 2, "w=Kx9mP2vL5nQ8"), 1},
	} {
		assert.Equal(t, strings.Repeat("*", 12), m.secret(&tc.finding))
		assert.Len(t, m.lines, tc.kept)
	}
}

func TestTruncateSHA(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "abc123de", truncateSHA("abc123def456"))
	assert.Equal(t, "short", truncateSHA("short"))
}

func TestSeverityToSARIF(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "error", severityToSARIF(types.SeverityCritical))
	assert.Equal(t, "error", severityToSARIF(types.SeverityHigh))
	assert.Equal(t, "warning", severityToSARIF(types.SeverityMedium))
	assert.Equal(t, "note", severityToSARIF(types.SeverityLow))
}
