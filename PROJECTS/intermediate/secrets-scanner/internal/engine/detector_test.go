/*
©AngelaMos | 2026
detector_test.go

Tests for engine/detector.go

Tests:
  AWS key, Stripe key, and password detection with entropy threshold
  Low-entropy secrets filtered by rule entropy gate
  Keyword pre-filter prevents unnecessary regex work
  Placeholder values suppressed by the filter chain
  Multi-finding chunks and line number attribution
  A zero byte ends a value and separates it from an operator, but the lines are
    only counted by their line breaks
  Findings of an inexact chunk are inexact too
  Allowed path (go.sum etc.) skips detection entirely
  High-entropy fallback detector fires when no rule matches
  High-entropy detector does not duplicate rule-matched findings, and leaves out a
    string that contains another one on the line, as the color tables of a chart
    library do
  secretGroup returns the first group that took part, or the whole match
  The search goes on behind a secret, also if the match went further, and inside
    of a secret that was rejected, but not inside of one that is rejected there
  The time for a line with thousands of matches does not grow with their square,
    and a value behind many others is found in full however long it is
  The name of a value is read from a line above it, also from the chunk before
  So is the command of an option, if a backslash ends every line in between
  A last resort only reports what no other rule found on the line, and of two
    of them it is always the same one
  A rule only looks at lines with one of its keywords, or at every line of the
    chunk if they are context
*/

package engine

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

func testRegistry() *rules.Registry {
	reg := rules.NewRegistry()
	reg.Register(&types.Rule{
		ID:          "test-aws-key",
		Description: "AWS Access Key ID",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"AKIA"},
		Pattern: regexp.MustCompile(
			`\b((?:AKIA)[0-9A-Z]{16})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	})
	reg.Register(&types.Rule{
		ID:          "test-generic-password",
		Description: "Generic Password",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"password"},
		Pattern: regexp.MustCompile(
			`(?i)password\s*[:=]\s*['"]([^'"]{8,})['"]`,
		),
		SecretGroup: 1,
		Entropy:     func() *float64 { f := 3.0; return &f }(),
		SecretType:  types.SecretTypePassword,
	})
	reg.Register(&types.Rule{
		ID:          "test-stripe-key",
		Description: "Stripe Live Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"sk_live_"},
		Pattern: regexp.MustCompile(
			`\b(sk_live_[a-zA-Z0-9]{24,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	})
	return reg
}

func TestDetectAWSKey(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{ //nolint:gosec
		Content:   `aws_key = "AKIAIOSFODNN7EXAMPLE"`,
		FilePath:  "config.py",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 1)
	assert.Equal(t, "test-aws-key", findings[0].RuleID)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", findings[0].Secret) //nolint:gosec
	assert.Equal(t, "config.py", findings[0].FilePath)
	assert.Equal(t, 1, findings[0].LineNumber)
	assert.Equal(t, types.SeverityCritical, findings[0].Severity)
}

func TestDetectStripeKey(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{ //nolint:gosec
		Content:   `STRIPE_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc`,
		FilePath:  "env.sh",
		LineStart: 10,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 1)
	assert.Equal(t, "test-stripe-key", findings[0].RuleID)
	assert.Equal(t,
		"sk_live_4eC39HqLyjWDarjtT1zdp7dc",
		findings[0].Secret,
	)
}

func TestDetectPasswordWithEntropy(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content:   `password = "xK9mP2vL5nQ8jR3t"`,
		FilePath:  "config.ini",
		LineStart: 5,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 1)
	assert.Equal(t, "test-generic-password", findings[0].RuleID)
	assert.Greater(t, findings[0].Entropy, 3.0)
}

func TestDetectPasswordLowEntropyFiltered(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content:   `password = "aaaaaaaaaa"`,
		FilePath:  "config.ini",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	assert.Empty(t, findings)
}

func TestDetectNoKeywords(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content:   "just some normal code here",
		FilePath:  "main.go",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	assert.Empty(t, findings)
}

func TestDetectPlaceholderFiltered(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content:   `password = "your-password-here"`,
		FilePath:  "config.py",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	assert.Empty(t, findings)
}

func TestDetectMultipleFindings(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content: `aws_key = "AKIAIOSFODNN7EXAMPLE"` + "\n" +
			`stripe = sk_live_4eC39HqLyjWDarjtT1zdp7dc`,
		FilePath:  "config.py",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 2)

	ruleIDs := map[string]bool{}
	for _, f := range findings {
		ruleIDs[f.RuleID] = true
	}
	assert.True(t, ruleIDs["test-aws-key"])
	assert.True(t, ruleIDs["test-stripe-key"])
}

func TestDetectLineNumbers(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content: "line 1\n" +
			"line 2\n" +
			`AKIAIOSFODNN7EXAMPLE` + "\n" +
			"line 4\n",
		FilePath:  "data.txt",
		LineStart: 10,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 1)
	assert.Equal(t, 12, findings[0].LineNumber)
}

func TestDetectEndsALineAtAZeroByte(t *testing.T) {
	t.Parallel()
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)

	findings := NewDetector(reg).Detect(types.Chunk{
		Content: "\x7fELF\x02\x00\x00\x00\n" +
			"symbols=\x00_ZN3xnl4Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S\x00\n" +
			"DB_PASSWORD=s3cret-w0rd\x00APP_ENV=production\x00\n" +
			"MASTER_KEY=Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S\x00tail\x00\n",
		FilePath:  "core",
		LineStart: 1,
	})

	require.Len(t, findings, 2)
	assert.Equal(t, "generic-password", findings[0].RuleID)
	assert.Equal(t, "s3cret-w0rd", findings[0].Secret)
	assert.Equal(t, "DB_PASSWORD=s3cret-w0rd", findings[0].LineContent)
	assert.Equal(t, 3, findings[0].LineNumber)
	assert.Equal(t, rules.EntropyRule.ID, findings[1].RuleID)
	assert.Equal(t, "Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S", findings[1].Secret)
	assert.Equal(t, 4, findings[1].LineNumber)
}

func TestDetectPassesOnThatAChunkIsInexact(t *testing.T) {
	t.Parallel()

	chunk := types.Chunk{
		Content: `password = "xK9mP2vL5nQ8jR3t"` + "\n" +
			"MASTER_KEY=Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S",
		FilePath: "app.db",
	}
	for _, inexact := range []bool{false, true} {
		chunk.Inexact = inexact
		findings := NewDetector(testRegistry()).Detect(chunk)
		require.Len(t, findings, 2)
		for _, f := range findings {
			assert.Equal(t, inexact, f.Inexact, f.RuleID)
		}
	}
}

func TestDetectAllowedPathFiltered(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{ //nolint:gosec
		Content:   `AKIAIOSFODNN7EXAMPLE`,
		FilePath:  "go.sum",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	assert.Empty(t, findings)
}

func TestSecretGroup(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(`(key|id)=(?:"(\w+)"|(\w+)|\*)`)
	for text, want := range map[string]int{
		`key="one"`: 2, `id=two`: 3, `key=*`: 0,
	} {
		loc := pattern.FindStringSubmatchIndex(text)
		assert.Equal(t, want, secretGroup(loc, 2), text)
		assert.Equal(t, 0, secretGroup(loc, 0), text)
	}
}

func detectWith(chunk types.Chunk, list ...*types.Rule) []types.Finding {
	reg := rules.NewRegistry()
	reg.Disable(rules.EntropyRule.ID)
	for _, rule := range list {
		reg.Register(rule)
	}
	return NewDetector(reg).Detect(chunk)
}

func TestDetectGoesOnBehindASecret(t *testing.T) {
	t.Parallel()

	rule := &types.Rule{
		ID: "pin", Keywords: []string{"pin"}, SecretGroup: 1,
		Pattern: regexp.MustCompile(`pin=(\d{4}|\*\S+)(?:&\w+=|\s|$)`),
		Allowlist: types.Allowlist{
			Values: []*regexp.Regexp{regexp.MustCompile(`^(?:\*|0000)`)},
		},
	}
	for line, want := range map[string][]string{
		"pin=1234&pin=5678":            {"1234", "5678"},
		"pin=0000&pin=1234&pin=0000":   {"1234"},
		"pin=*pin=1234&pin=5678&x=":    {"1234", "5678"},
		"pin=*pin=*pin=1234 pin=5678":  {"5678"},
		"pin=0000":                     nil,
		strings.Repeat("pin=0000&", 9): nil,
	} {
		var got []string
		for _, f := range detectWith(types.Chunk{Content: line}, rule) {
			got = append(got, f.Secret)
		}
		assert.Equal(t, want, got, line)
	}
}

func TestDetectTakesNoLongerForManyMatchesInALine(t *testing.T) {
	t.Parallel()

	const matches, limit = 40_000, 2 * time.Minute
	for name, tc := range map[string]struct{ unit, tail, pattern string }{
		"reads to the end for each match": {
			`pin=1;`, ``, `pin=\S*!|pin=(\d);`,
		},
		"matches where a window ends": {
			`pin=1;a="bc;`, ``, `pin=\S*"(?:\W|$)|pin=(\d);`,
		},
		"matches wherever a window ends": {
			`pin=1;`, ` `, `pin=[^\s<]*$|pin=(\d);`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rule := &types.Rule{
				ID: "pin", Keywords: []string{"pin"}, SecretGroup: 1,
				Pattern: regexp.MustCompile(tc.pattern),
			}
			line := strings.Repeat(tc.unit, matches) + tc.tail
			found := make(chan int)
			go func() {
				found <- len(detectWith(types.Chunk{Content: line}, rule))
			}()
			select {
			case count := <-found:
				assert.Equal(t, matches, count)
			case <-time.After(limit):
				t.Fatalf("still searching after %s", limit)
			}
		})
	}
}

func TestDetectDoesNotSearchAWholeLineAgainForTheNameAboveIt(t *testing.T) {
	const secrets = 5000
	rule := &types.Rule{
		ID: "pin", Keywords: []string{"pin"}, SecretGroup: 1,
		Pattern: regexp.MustCompile(`pin(?: value:)? ?=?(\d{4});`),
	}
	var line strings.Builder
	line.WriteString("value: 9999;")
	for i := range secrets {
		fmt.Fprintf(&line, "pin=%04d;", i)
	}

	allocated := func(above string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		found := detectWith(types.Chunk{Content: above + line.String()}, rule)
		runtime.ReadMemStats(&after)
		assert.Len(t, found, secrets+strings.Count(above, "pin"))
		return after.TotalAlloc - before.TotalAlloc
	}
	assert.Less(t, allocated("name: pin\n"), allocated("")*3/2)
}

func TestDetectFindsLongValuesBehindManyOthers(t *testing.T) {
	t.Parallel()

	lengths := []int{12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 9000, 4096, 16}
	for length := 225; length < 275; length++ {
		lengths = append(lengths, length)
	}
	var line strings.Builder
	want := make([]string, 0, len(lengths))
	for i, length := range lengths {
		value := fmt.Sprintf("%03d", i) + strings.Repeat("aB3dE6gH", length/8+1)
		want = append(want, value[:length])
		line.WriteString("x password=" + value[:length] + " ")
	}
	assert.Equal(t, want, secretsOf(passwordRule, line.String()))
}

func TestDetectReadsANameOnALineAboveItsValue(t *testing.T) {
	t.Parallel()

	for _, block := range []string{
		"        - name: DB_PASSWORD\n          value: VALUE",
		"        - name: DB_PASSWORD\n          value: \"VALUE\"",
		"  \"name\": \"DB_PASSWORD\",\n  \"value\": \"VALUE\"",
		"  \"name\": \"DB_PASSWORD\",\n  \"slot\": false,\n  \"value\": \"VALUE\"",
		"  \"adminPassword\": {\n    \"value\": \"VALUE\"",
		"  \"adminPassword\": {\n    \"type\": \"securestring\",\n" +
			"    \"defaultValue\": \"VALUE\"",
		"variable \"db_password\" {\n  type = string\n\n  default = \"VALUE\"",
		"  DBPassword:\n    Type: String\n    Default: VALUE",
		"  name  = \"DB_PASSWORD\"\n  value = \"VALUE\"",
		"<name>db.Password</name>\r\n  <value>VALUE</value>",
		"  <param-name>db.Password</param-name>\n" +
			"  <param-value>VALUE</param-value>",
		"<setting name=\"Password\">\n  <value>VALUE</value>",
		"<AdministratorPassword>\n  <Value>VALUE</Value>",
		"<key>Password</key>\n\t<string>VALUE</string>",
		"<key>DBPassword</key>\n<string>VALUE</string>",
		"  \"ParameterKey\": \"DBPassword\",\n  \"ParameterValue\": \"VALUE\"",
		"- ParameterKey: DBPassword\n  ParameterValue: VALUE",
	} {
		lines := strings.Replace(block, "VALUE", randomPassword, 1)
		last := strings.LastIndexByte(lines, '\n')
		above, line := lines[:last], lines[last+1:]
		for _, chunk := range []types.Chunk{
			{Content: "x: 1\n" + lines},
			{Content: line, Above: "x: 1\n" + above},
		} {
			chunk.LineStart = 9 - strings.Count(chunk.Content, "\n")
			findings := builtinDetector().Detect(chunk)
			require.Len(t, findings, 1, lines)
			assert.Equal(t, randomPassword, findings[0].Secret, lines)
			assert.Equal(t, 9, findings[0].LineNumber, lines)
			assert.Equal(t, line, findings[0].LineContent, lines)
		}
	}

	for _, lines := range []string{
		"- name: DB_PASSWORD\n  valueFrom: abc1def2ghi3",
		"- name: DB_PASSWORD\n  value: $(DB_PASSWORD_1)",
		"- name: DB_PASSWORD\n- name: PORT\n  value: abc1def2ghi3",
		"\"name\": \"DB_PASSWORD\"\n}, {\n  \"value\": \"abc1def2ghi3\"",
		"password:\n  user: abc1def2ghi3",
		"password_length:\n  default: abc1def2ghi3",
	} {
		assert.Empty(t, builtinDetector().Detect(
			types.Chunk{Content: lines},
		), lines)
	}
}

func TestDetectReadsAnOptionOnTheLineAboveItsValue(t *testing.T) {
	t.Parallel()

	for _, block := range []string{
		"    args:\n      - --requirepass\n      - VALUE",
		"    args:\n    - \"--requirepass\"\n    - \"VALUE\"",
		"  \"args\": [\n    \"--db-password\",\n    \"VALUE\",",
		"run([\n    '--password',\n    'VALUE'",
		"parser.add_argument(\n    \"-p\",\n    \"--password\",\n" +
			"    type=str,\n    default=\"VALUE\",",
		"@click.option(\n    \"--password\",\n    \"-p\",\n    default=\"VALUE\",",
		"aws ssm put-parameter \\\n    --name \"/prod/db/password\" \\\n" +
			"    --type \"SecureString\" \\\n    --value \"VALUE\"",
		"az keyvault secret set \\\n  -n db-password \\\n" +
			"  --vault-name prod \\\n  --value VALUE \\",
		"aws secretsmanager create-secret --name db-password \\\n" +
			"  --secret-string VALUE",
		"aws secretsmanager create-secret `\n  --name db/password `\n" +
			"  --secret-string 'VALUE'",
		"aws ssm put-parameter --name db-password \\\n--value VALUE",
	} {
		lines := strings.Replace(block, "VALUE", randomPassword, 1)
		last := strings.LastIndexByte(lines, '\n')
		for _, chunk := range []types.Chunk{
			{Content: lines, LineStart: 9 - strings.Count(lines, "\n")},
			{Content: lines[last+1:], Above: lines[:last], LineStart: 9},
		} {
			findings := builtinDetector().Detect(chunk)
			require.Len(t, findings, 1, lines)
			assert.Equal(t, randomPassword, findings[0].Secret, lines)
			assert.Equal(t, 9, findings[0].LineNumber, lines)
		}
	}

	for _, password := range []string{"Winter2024!)", "aB3(kL;9,x"} {
		assert.Equal(t, []string{password},
			secretsOf(passwordRule, "- --requirepass\n- "+password))
	}

	for _, lines := range []string{
		"- --password\n- $(DB_PASSWORD_1)",
		"\"--password\",\nhashedPassword2x3,",
		"- --password-file\n- run1secrets2db",
		"- --password\n- --port\n- a1b2c3d4e5",
		"- --password\n- user: a1b2c3d4e5",
		"\"--password\",\n\"--p4ssw0rd-stdin\",",
	} {
		assert.Empty(t,
			builtinDetector().Detect(types.Chunk{Content: lines}), lines)
	}
}

func TestDetectReadsAnAssignmentThatGoesOnInTheNextLine(t *testing.T) {
	t.Parallel()

	const key = "Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S"
	for block, ruleID := range map[string]string{
		"const JWT_SECRET =\n  \"VALUE\";":                   "generic-secret",
		"API_TOKEN = (\n    \"VALUE\"\n)":                    "generic-token",
		"  \"access_token\":\n    \"VALUE\",":                "generic-token",
		"String password =\n        \"VALUE\";":              passwordRule,
		"db_password: |\n  VALUE":                            passwordRule,
		"password: >-\n  VALUE":                              passwordRule,
		"db_pwd: |\n  VALUE":                                 passwordRule,
		"api_key: |\n  VALUE":                                "generic-api-key",
		"\"github_token\": >-\n  VALUE":                      "generic-token",
		"private static final String SALT =\n    \"VALUE\";": rules.EntropyRule.ID,
		"  erlang-cookie: |\n    VALUE":                      rules.EntropyRule.ID,
		"  credentials: |-\n    VALUE":                       rules.EntropyRule.ID,
	} {
		lines := strings.Replace(block, "VALUE", key, 1)
		findings := builtinDetector().Detect(
			types.Chunk{Content: lines, LineStart: 8},
		)
		require.Len(t, findings, 1, lines)
		assert.Equal(t, ruleID, findings[0].RuleID, lines)
		assert.Equal(t, key, findings[0].Secret, lines)
		assert.Equal(t, 9, findings[0].LineNumber, lines)
	}

	for _, lines := range []string{
		"password:\n  user: abc1def2ghi3",
		"class Password:\n    \"\"\"A password with 8 or more characters\"\"\"",
		"errors.password =\n  \"A password needs 8 or more characters\";",
		"if password:\n    login2x3y(password1)",
		"password = (\n    first_part_1 + second_part_2",
		"password: |\n  2fa-code first, then the password",
		"password: -\n  login2x3y9",
		"password |\n  login2x3y9",
		"secret: |\n  -----BEGIN CERTIFICATE-----",
		"salt =\n  \"Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S",
		"hash =\n  a1b2c3d4e5",
	} {
		assert.Empty(t,
			builtinDetector().Detect(types.Chunk{Content: lines}), lines)
	}
}

func TestDetectTakesNoNameForTheValueOfTheLineAbove(t *testing.T) {
	t.Parallel()

	for _, lines := range []string{
		"# Database password:\n\"db_password\": os.environ[\"DB_PW\"],",
		"# Database password:\n'db_password' => env('DB_PW'),",
		"# Database password:\n\"db_password\" = var.db_pw",
		"# Database password:\n\"adminUser1\": \"root\",",
		"# Database password:\n\"adminUser1\": root,",
		"# Database password:\n'adminUser1' => root,",
		"# Database password:\n`adminUser1` -> root",
		"mapOf(password =\n\"adminUser1\" to root,",
		"password: str =\n\"db_password\": \"hunter2\",",
		"creds = (\n\"db_password\", \"hunter2\",",
		"password = (\n\"db_password\", \"hunter2\",",
		"mapOf(password =\n\"db_password\" to \"hunter2\",",
		"# The names of what holds a password:\n\"smtp_password\",",
		"// The names of what holds a password:\n\"smtp_password\",",
		"/* The names of what holds a password:\n\"smtp_password\",",
		" * The names of what holds a password:\n\"smtp_password\",",
		"-- The names of what holds a password:\n'smtp_password',",
		"; The names of what holds a password:\n\"smtp_password\",",
		"<!-- The names of what holds a password:\n\"smtp_password\",",
		"\"--password\",\n\"db_password\": \"hunter2\",",
		"- --password\n- \"db_password\": hunter2",
		"  app.secret: |\n    username=app1user99x",
		"  app.secret: |\n    DB_USER=app1user99x",
		"  settings: |\n    app1user99x",
		"  password: |\n    ROOTPASS=hunter2",
	} {
		assert.Empty(t,
			builtinDetector().Detect(types.Chunk{Content: lines}), lines)
	}
	for block, value := range map[string]string{
		"# password:\n\"VALUE\",":                    "correct-horse-battery",
		"// The first password:\n\"VALUE\",":         "Password2024!",
		"# password:\n\"VALUE\", # don't share":      "Winter2024",
		"password = (\n\"VALUE\", salt)":             "Winter2024",
		"ALTER USER bob SET password =\n  'VALUE';":  "Winter''2024!",
		"const password =\n  \"VALUE\";":             "mysecretpassword",
		"curl -d '{\"password\":\n  \"VALUE\"}' x":   "Winter2024!",
		"\"--password\",\n\"VALUE\", \"--port\",":    "Winter2024",
		"\"--password\",\n\"VALUE\",":                "correct horse battery",
		"db-password: |\n  VALUE":                    "k=9mP2vL5nQ8",
		"  db-password: |\n    VALUE":                "A1B2=C3D4E5",
		"  client_secret: |\n    VALUE":              "Kx9=mP2vL5nQ8",
		"  db-password: |\n    VALUE\n  user: bob":   "Winter:2024!",
		"const password =\n  \"VALUE\" as string;":   "Password2024!",
		"- name: DB_PASSWORD\n  value: Pwd=VALUE;a=": "Winter2024!",
	} {
		lines := strings.Replace(block, "VALUE", value, 1)
		findings := builtinDetector().Detect(types.Chunk{Content: lines})
		require.Len(t, findings, 1, lines)
		assert.Equal(t, value, findings[0].Secret, lines)
	}
}

func TestDetectAddsToALineOnlyWhatStandsInIt(t *testing.T) {
	t.Parallel()

	for _, lines := range []string{
		"curl -u bob:Winter2024! https://acme.io \\\n  -H 'a: b'",
		"curl https://bob:Winter2024!@acme.io \\\n  -u bob:$PW",
		"{\"password\": \"Winter2024!\", \"name\": \"db\",\n  \"value\": \"x\"",
	} {
		findings := builtinDetector().Detect(types.Chunk{
			Content: lines, LineStart: 1,
		})
		require.Len(t, findings, 1, lines)
		assert.Equal(t, 1, findings[0].LineNumber, lines)
		assert.Equal(t, "Winter2024!", findings[0].Secret, lines)
	}

	above := "curl -u bob:Winter2024! \\"
	assert.Empty(t, builtinDetector().Detect(types.Chunk{
		Above: above, Content: "  -H 'a: b'",
	}))
}

func TestDetectReadsTheCommandOnTheLinesAboveAnOption(t *testing.T) {
	t.Parallel()

	const header = "  -H 'Accept: a/b, c/d' \\\n"
	for _, lines := range []string{
		"curl -X POST https://acme.io/api \\\n  -u bob:VALUE \\",
		"curl -X POST \\\n  https://acme.io/api \\\n  -H 'X: 1' \\\n  -u bob:VALUE",
		"curl \\\n" + strings.Repeat(header, types.LinesAbove-1) +
			"  --user 'bob:VALUE' https://acme.io",
		"RUN apk add curl && \\\n  curl https://acme.io/a.tar \\\n" +
			"    -u \"bob:VALUE\" \\",
		"  - curl https://acme.io/api \\\n      -u bob:VALUE",
		"mysql \\\r\n  -h db \\\r\n  -u root \\\r\n  -pVALUE \\",
		"docker login acme.io \\\n-u bob \\\n-p VALUE",
	} {
		lines = strings.Replace(lines, "VALUE", randomPassword, 1)
		lines = strings.ReplaceAll(lines, "\r\n", "\n")
		last := strings.LastIndexByte(lines, '\n')
		for _, chunk := range []types.Chunk{
			{Content: lines + "\n  -d @body.json", LineStart: 1},
			{
				Content: lines[last+1:], Above: "x: 1\n" + lines[:last],
				LineStart: 1 + strings.Count(lines, "\n"),
			},
		} {
			findings := builtinDetector().Detect(chunk)
			require.Len(t, findings, 1, lines)
			assert.Equal(t, randomPassword, findings[0].Secret, lines)
			assert.Equal(t,
				1+strings.Count(lines, "\n"), findings[0].LineNumber, lines)
			assert.Equal(t, lines[last+1:], findings[0].LineContent)
		}
	}

	for _, lines := range []string{
		"curl https://acme.io\n  -u bob:VALUE",
		"curl \\\n" + strings.Repeat(header, types.LinesAbove) + "  -u bob:VALUE",
		"curl https://acme.io \\\n  | sudo \\\n  -u app:VALUE",
		"docker login acme.io && \\\ndocker run \\\n  -p VALUE",
	} {
		lines = strings.Replace(lines, "VALUE", randomPassword, 1)
		assert.Empty(t,
			builtinDetector().Detect(types.Chunk{Content: lines}), lines)
	}
}

func TestDetectLooksForANameAsFarInTheChunkBefore(t *testing.T) {
	t.Parallel()

	for distance := range 2 * types.LinesAbove {
		above := strings.Split(
			"password:"+strings.Repeat("\n  type: string", distance), "\n",
		)
		value := "\n  default: " + randomPassword
		before := above[max(0, len(above)-types.LinesAbove):]
		for _, chunk := range []types.Chunk{
			{Content: strings.Join(above, "\n") + value},
			{Content: value, Above: strings.Join(before, "\n")},
		} {
			findings := detectWith(chunk, &types.Rule{
				ID: "password", Keywords: []string{"password"},
				Pattern:     regexp.MustCompile(`password: default: (\w+)`),
				SecretGroup: 1,
			})
			assert.Equal(t,
				distance < types.LinesAbove, len(findings) == 1, distance)
		}
	}
}

func TestDetectAsksALastResortLast(t *testing.T) {
	t.Parallel()

	rule := func(id, pattern string, lastResort bool) *types.Rule {
		return &types.Rule{
			ID: id, Keywords: []string{"://"}, SecretGroup: 1,
			Pattern: regexp.MustCompile(pattern), LastResort: lastResort,
		}
	}
	chunk := types.Chunk{
		Content: "db://u:s3cret@a\nhttp://u:s3cret@b", LineStart: 1,
	}
	for range 20 {
		findings := detectWith(chunk,
			rule("some", `\w+:(\w+)@`, true),
			rule("any", `\w+://\w+:(\w+)@`, true),
			rule("db", `(db://\w+:\w+@)`, false),
		)
		require.Len(t, findings, 2)
		assert.Equal(t, "db", findings[0].RuleID)
		assert.Equal(t, "any", findings[1].RuleID)
		assert.Equal(t, 2, findings[1].LineNumber)
	}
}

func TestDetectReportsThePasswordOfAURLOnceOnALongLine(t *testing.T) {
	t.Parallel()

	line := `{"database": "postgres://app:Kx9mP2vL5nQ8@db.acme.io/app", "keys": [`
	for i := range mostCompared + 100 {
		line += fmt.Sprintf(`"sk_live_%024d", `, i*7919)
	}
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	findings := NewDetector(reg).Detect(types.Chunk{Content: line})
	require.Greater(t, len(findings), mostCompared)
	for _, finding := range findings {
		assert.NotEqual(t, "Kx9mP2vL5nQ8", finding.Secret)
	}
}

func TestDetectReportsNoPartOfWhatTheUserAllows(t *testing.T) {
	t.Parallel()

	const line = "DB_URL=postgres://app:Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf@db.dev.test/app"
	for name, tc := range map[string]struct {
		allowlist types.Allowlist
		line      string
		want      []string
	}{
		"nothing":          {types.Allowlist{}, line, []string{"postgres-connection"}},
		"the value":        {allowValues(`^postgres://app:Zk3v`), line, nil},
		"a word in it":     {types.Allowlist{Stopwords: []string{"db.dev.test"}}, line, nil},
		"the password":     {allowValues(`^Zk3v`), line, []string{"postgres-connection"}},
		"only another one": {allowValues(`^postgres://x`), line, []string{"postgres-connection"}},
		"one of two values": {
			allowValues(`^postgres://app:Zk3v`),
			line + " MQ_URL=amqp://app:Hf6dW4cN8bY7tR2m@mq/x",
			[]string{"url-password"},
		},
		"a value inside of a longer one": {
			allowValues(`^Winter2024!$`),
			`password="Winter2024!" url=https://bob:Winter2024!x9@acme.io`,
			[]string{"url-password"},
		},
		"a value with its name on the line above": {
			allowValues(`^s3cret!Zk3v`),
			"const DB_PASSWORD =\n  \"s3cret!Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf\";",
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reg := rules.NewRegistry()
			rules.RegisterBuiltins(reg)
			reg.SetAllowlist(tc.allowlist)
			var got []string
			for _, f := range NewDetector(reg).Detect(
				types.Chunk{Content: tc.line},
			) {
				got = append(got, f.RuleID)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func allowValues(pattern string) types.Allowlist {
	return types.Allowlist{
		Values: []*regexp.Regexp{regexp.MustCompile(pattern)},
	}
}

func TestDetectOnlySearchesLinesWithAKeywordUnlessItIsContext(t *testing.T) {
	t.Parallel()

	rule := &types.Rule{
		ID: "bot", Keywords: []string{"Bot"}, SecretGroup: 1,
		Pattern: regexp.MustCompile(`(\d{8}:\w+)`),
	}
	chunk := types.Chunk{Content: "bot:\n12345678:abc\nBOT=12345678:def"}
	findings := detectWith(chunk, rule)
	require.Len(t, findings, 1)
	assert.Equal(t, "12345678:def", findings[0].Secret)

	rule.KeywordsAreContext = true
	assert.Len(t, detectWith(chunk, rule), 2)
}

func TestDetectHighEntropy(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{
		Content:   `secret = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u"`,
		FilePath:  "config.py",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	require.Len(t, findings, 1)
	assert.Equal(t, "high-entropy-string", findings[0].RuleID)
	assert.Equal(t, types.SeverityMedium, findings[0].Severity)
	assert.Greater(t, findings[0].Entropy, 4.0)
}

func TestDetectHighEntropyReportsOneOfTheColorTablesInALine(t *testing.T) {
	t.Parallel()

	const colors = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	findings := NewDetector(testRegistry()).Detect(types.Chunk{
		Content: `x=c("` + colors + `","` + colors + `fdb462","` +
			colors + `fdb462b3de69")`,
	})
	require.Len(t, findings, 1)
	assert.Equal(t, colors, findings[0].Secret)
}

func TestDetectHighEntropyComparesAStringWithTheLongestInItsLine(t *testing.T) {
	t.Parallel()

	const colors = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec
	for others, want := range map[int]int{
		mostCompared - 1: mostCompared, mostCompared: mostCompared + 2,
	} {
		table := []byte(colors + "a")
		line := "value: " + colors
		for range others {
			random.Shuffle(len(table), func(i, j int) {
				table[i], table[j] = table[j], table[i]
			})
			line += " " + string(table)
		}
		findings := NewDetector(testRegistry()).Detect(types.Chunk{
			Content: "name: colors\n" + line + " " + colors + "fdb462",
		})
		assert.Len(t, findings, want)
	}
}

func TestDetectHighEntropyNotDuplicated(t *testing.T) {
	t.Parallel()
	d := NewDetector(testRegistry())

	chunk := types.Chunk{ //nolint:gosec
		Content:   `aws_key = "AKIAIOSFODNN7EXAMPLE"`,
		FilePath:  "config.py",
		LineStart: 1,
	}

	findings := d.Detect(chunk)
	ruleIDs := map[string]bool{}
	for _, f := range findings {
		ruleIDs[f.RuleID] = true
	}
	assert.True(t, ruleIDs["test-aws-key"])
	assert.False(
		t,
		ruleIDs["high-entropy-string"],
		"entropy detector should not duplicate rule findings",
	)
}
