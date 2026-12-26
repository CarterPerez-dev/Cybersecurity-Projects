/*
©AngelaMos | 2026
filter_test.go

Tests for engine/filter.go

Tests:
  IsStopword with exact stopwords, substrings, random parts, paths, and
    per-rule extra words
  IsPlaceholder with example patterns, template vars, CHANGEME, none, xxxx, and
    descriptions in brackets, against secrets in brackets
  IsTemplated with shell/Python/JS/Go/Spring/Helm environment read patterns,
    and with connection strings whose password is filled in later
  IsReference with paths, URLs, and dotted names of secrets, against passwords
    and random values that only look like them
  HasAssignmentOperator with =, :, :=, => and negative cases (imports, bare names)
  IsAllowedPath against GlobalPathAllowlist (go.sum, vendor, dist/*.min.js, etc.)
  FilterFinding composing all checks into a single pass/fail decision
*/

package engine

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

func TestIsStopword(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		secret string
		extra  []string
		want   bool
	}{
		"exact stopword": {
			secret: "cache",
			want:   true,
		},
		"contains stopword substring": { //nolint:gosec
			secret: "admin_cache_key_value",
			want:   true,
		},
		"random high entropy secret": { //nolint:gosec
			secret: "xK9mP2vL5nQ8jR3t",
			want:   false,
		},
		"extra stopwords match": {
			secret: "myCustomWord123",
			extra:  []string{"custom"},
			want:   true,
		},
		"short stopword ignored": {
			secret: "abcXYZ",
			extra:  []string{"ab"},
			want:   false,
		},
		"real api key not stopped": { //nolint:gosec
			secret: "AKIAIOSFODNN7EXAMPLE",
			want:   false,
		},
		"random part next to a stopword": {
			secret: "Kx92-node-Zp71mQ",
			want:   false,
		},
		"one number is not random": {
			secret: "oauth2_client_v3",
			want:   true,
		},
		"id in a path with a stopword": {
			secret: "channel/UCxzC4EngIsMrPmbm6Nxvb",
			want:   true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := IsStopword(tc.secret, tc.extra)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsPlaceholder(t *testing.T) { //nolint:dupl
	t.Parallel()

	tests := map[string]struct {
		secret string
		want   bool
	}{
		"example key": {
			secret: "EXAMPLE_KEY",
			want:   true,
		},
		"your-api-key": {
			secret: "your-api-key",
			want:   true,
		},
		stopwordPlaceholder: {
			secret: stopwordPlaceholder,
			want:   true,
		},
		"xxxx pattern": {
			secret: "xxxxxxxxxxxx",
			want:   true,
		},
		"stars pattern": {
			secret: "****",
			want:   true,
		},
		"template var dollar": { //nolint:gosec
			secret: "${SECRET_KEY}",
			want:   true,
		},
		"template var braces": { //nolint:gosec
			secret: "{{api_token}}",
			want:   true,
		},
		"CHANGEME": {
			secret: "CHANGEME",
			want:   true,
		},
		"none": {
			secret: "none",
			want:   true,
		},
		"real secret not placeholder": { //nolint:gosec
			secret: "sk_live_4eC39HqLyjWDarjtT1",
			want:   false,
		},
		"real aws key not placeholder": { //nolint:gosec
			secret: "AKIAIOSFODNN7ABCDEFG",
			want:   false,
		},
		"constant in angle brackets": {secret: "<YOUR_API_KEY>", want: true},
		"request in angle brackets":  {secret: "<REPLACE_ME>", want: true},
		"words in angle brackets":    {secret: "<your token here>", want: true},
		"length in angle brackets": {
			secret: "<a 64 digit hex string>",
			want:   true,
		},
		"name in braces":     {secret: "{your_password}", want: true},
		"name with a number": {secret: "{password1}", want: true},
		"position in braces": {secret: "{2}", want: true},
		"expression in braces": {
			secret: "{base64.b64encode(self.secret).decode()}",
			want:   true,
		},
		"format verb in braces":    {secret: "{%s}", want: true},
		"shell variable in braces": {secret: "{$DB_PASSWORD}", want: true},
		"foreign words in brackets": {
			secret: "<tu contraseña aquí…>", want: true,
		},
		"random text in braces": {secret: "{xK9mP2vL5nQ8jR3t}", want: false},
		"random text in angle brackets": {
			secret: "<xK9mP2vL5nQ8jR3t>", want: false,
		},
		"uuid in braces": {
			secret: "{3f2504e0-4f89-11d3-9a0c-0305e82c3301}", want: false,
		},
		"symbols in braces":        {secret: "{Winter;Rain!}", want: false},
		"symbols next to others":   {secret: "{'Q`Sx(!`9KRi}", want: false},
		"weak password in braces":  {secret: "{Password123!}", want: false},
		"braces in random text":    {secret: "{xK9m}P2vL5nQ8", want: false},
		"brackets in random text":  {secret: "xK9m<P2vL>5nQ8", want: false},
		"random word after a name": {secret: "{key xK9mP2vL5nQ8}", want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := IsPlaceholder(tc.secret)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsTemplated(t *testing.T) { //nolint:dupl
	t.Parallel()

	tests := map[string]struct {
		secret string
		want   bool
	}{
		"dollar brace": {
			secret: "${DB_PASSWORD}",
			want:   true,
		},
		"double brace": { //nolint:gosec
			secret: "{{api_key}}",
			want:   true,
		},
		"os getenv": { //nolint:gosec
			secret: `os.Getenv("SECRET_KEY")`,
			want:   true,
		},
		"process env": { //nolint:gosec
			secret: "process.env.API_KEY",
			want:   true,
		},
		"system getenv": { //nolint:gosec
			secret: `System.getenv("TOKEN")`,
			want:   true,
		},
		"ruby env": { //nolint:gosec
			secret: `ENV["SECRET"]`,
			want:   true,
		},
		"real secret": {
			secret: "ghp_ABCDEFabcdef1234567890GHIJKL",
			want:   false,
		},
		"viper get": {
			secret: `viper.GetString("api_key")`,
			want:   true,
		},
		"python config get": { //nolint:gosec
			secret: `config.get("secret")`,
			want:   true,
		},
		"spring value annotation": { //nolint:gosec
			secret: `@Value("${db.password}")`,
			want:   true,
		},
		"helm template": {
			secret: `{{ .Values.secretKey }}`,
			want:   true,
		},
		"erb template":      {secret: `<%=password%>`, want: true},
		"text put together": {secret: `{" + password + "}`, want: true},
		"text put together without blanks": {
			secret: `{'+password+'}`, want: true,
		},
		"quote and symbol in braces": {secret: `{"&pjGd_|8}`, want: false},
		"format verbs in a connection string": {
			secret: `postgres://%s:%s@db/app`,
			want:   true,
		},
		"shell variable in a connection string": {
			secret: `redis://:$REDIS_PASSWORD@cache:6379/0`,
			want:   true,
		},
		"real connection string": { //nolint:gosec
			secret: `postgres://app:s3cRetP4ss@db/app`,
			want:   false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := IsTemplated(tc.secret)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsReference(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		secret string
		want   bool
	}{
		"attribute":            {"settings.db.password_1", true},
		"constant":             {"Config::API_KEY_2", true},
		"camel case":           {"page.nextContinuationToken", true},
		"password with a year": {"Winter.2024", false},
		"password of a name":   {"john.smith1980", false},
		"password of words":    {"Monkey.Banana99", false},
		"secret comes first":   {"Secret.Garden99", false},
		"secret in the middle": {"My.Secret.Garden99", false},
		"secret and a year":    {"Password.2024", false},
		"absolute path":        {"/run/secrets/db_password1", true},
		"relative path":        {"../keys/server2.pem", true},
		"home path":            {"~/.ssh/id_rsa", true},
		"url":                  {"https://auth.acme.io/oauth2/token", true},
		"url with a token":     {"https://acme.io/h?sig=Zk3vQ9xL", false},
		"json web token":       {"eyJhbGciOiJ9.eyJzdWIiOjF9.a1b2c3", false},
		"base64 with a slash":  {"/9j4AAQSkZJRgABAQ1d2", false},
		"random with a dot":    {"xK9m.P2vL5nQ8jR3t", false},
		"word":                 {"password", false},
		"password with spaces": {"correct horse battery", false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, IsReference(tc.secret))
		})
	}
}

func TestHasAssignmentOperator(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		line string
		want bool
	}{
		"equals sign": {
			line: `password = "secret123"`,
			want: true,
		},
		"colon": {
			line: `token: sk_live_abc123def456`,
			want: true,
		},
		"walrus operator": {
			line: `key := "some_value"`,
			want: true,
		},
		"arrow function": {
			line: `secret => "value"`,
			want: true,
		},
		"function call no operator": {
			line: `getPassword(name)`,
			want: false,
		},
		"import statement": {
			line: `import password_module`,
			want: false,
		},
		"just a variable name": {
			line: `password_variable`,
			want: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := HasAssignmentOperator(tc.line)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsAllowedPath(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		path string
		want bool
	}{
		"go.sum": {
			path: "go.sum",
			want: true,
		},
		"package-lock": {
			path: "package-lock.json",
			want: true,
		},
		"node_modules": {
			path: "node_modules/pkg/index.js",
			want: true,
		},
		"vendor": {
			path: "vendor/lib/code.go",
			want: true,
		},
		"git objects": {
			path: ".git/objects/pack/abc",
			want: true,
		},
		"minified js": {
			path: "dist/bundle.min.js",
			want: true,
		},
		"png image": {
			path: "assets/logo.png",
			want: true,
		},
		"source code not allowed": {
			path: "src/main.go",
			want: false,
		},
		"config file not allowed": {
			path: "config.yaml",
			want: false,
		},
		"env file not allowed": {
			path: ".env",
			want: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := IsAllowedPath(
				tc.path,
				rules.GlobalPathAllowlist,
			)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFilterFinding(t *testing.T) {
	t.Parallel()

	emptyRule := &types.Rule{
		Allowlist: types.Allowlist{},
	}
	threshold := 3.0
	fixedFormat := &types.Rule{
		Pattern:   regexp.MustCompile(`sk_test_\w+`),
		Allowlist: types.Allowlist{Stopwords: []string{"sandbox"}},
	}
	withThreshold := &types.Rule{
		Pattern: fixedFormat.Pattern, Entropy: &threshold,
	}

	tests := map[string]struct {
		finding *types.Finding
		rule    *types.Rule
		want    bool
	}{
		"real secret passes filter": {
			finding: &types.Finding{ //nolint:gosec
				Secret:   "AKIAIOSFODNN7ABCDEFG",
				FilePath: "src/config.py",
			},
			rule: emptyRule,
			want: true,
		},
		"placeholder filtered out": {
			finding: &types.Finding{
				Secret:   "your-api-key-here",
				FilePath: "src/config.py",
			},
			rule: emptyRule,
			want: false,
		},
		"template filtered out": {
			finding: &types.Finding{ //nolint:gosec
				Secret:   "${SECRET_KEY}",
				FilePath: "src/config.py",
			},
			rule: emptyRule,
			want: false,
		},
		"allowed path filtered out": {
			finding: &types.Finding{
				Secret:   "real_secret_value_here",
				FilePath: "go.sum",
			},
			rule: emptyRule,
			want: false,
		},
		"stopword filtered out": {
			finding: &types.Finding{
				Secret:   "admin_endpoint_builder",
				FilePath: "src/config.py",
			},
			rule: emptyRule,
			want: false,
		},
		"stopword in a fixed format passes filter": {
			finding: &types.Finding{
				Secret:   "sk_test_abcdefghijkl",
				FilePath: "src/config.py",
			},
			rule: fixedFormat,
			want: true,
		},
		"stopword filtered out with an entropy threshold": {
			finding: &types.Finding{
				Secret:   "sk_test_abcdefghijkl",
				FilePath: "src/config.py",
			},
			rule: withThreshold,
			want: false,
		},
		"stopword of the rule filtered out in a fixed format": {
			finding: &types.Finding{
				Secret:   "sk_test_sandboxijkl",
				FilePath: "src/config.py",
			},
			rule: fixedFormat,
			want: false,
		},
		"reference filtered out": {
			finding: &types.Finding{
				Secret:   "settings.database.password",
				FilePath: "src/config.py",
			},
			rule: withThreshold,
			want: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := FilterFinding(tc.finding, tc.rule)
			assert.Equal(t, tc.want, got)
		})
	}
}
