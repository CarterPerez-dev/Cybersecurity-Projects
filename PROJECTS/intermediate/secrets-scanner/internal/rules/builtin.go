/*
©AngelaMos | 2026
builtin.go

Built-in catalog of 152 detection rules

Defines builtinRules, a catalog of compiled Rule structs covering AWS,
GitHub, GitLab, GCP, Azure, Slack, Stripe, Twilio, SendGrid, Shopify, npm,
PyPI, JWT, SSH private keys, database connection strings, and more. Each rule
carries keywords for fast pre-filtering, a regex, an optional entropy minimum,
and a SecretGroup index to extract the actual secret value from a match.

What a pattern has to respect:
  Every string it can match contains one of the rule's keywords, otherwise the
  rule never runs on it. The exceptions are formats that say too little on
  their own, such as Telegram bot tokens: there the keywords name the provider
  and act as required context. Those rules set KeywordsAreContext.

  It captures the whole token. A closing \b cuts tokens whose alphabet has
  symbols, because it finds no boundary after a final - or =. Such a pattern
  ends in endOfKey or in an open-ended quantifier.

The generic rules and those for keys without a format of their own go by a name.
assignment.go builds their patterns. For one word, the entropy threshold sets
the minimum length: 3.0 bits need at least 8 different characters, 3.5 bits at
least 12.

People repeat characters. Summer2024 has 2.9 bits, and so do many passwords of
up to 10 characters. So the rules for passwords have a second, lower threshold,
MixedEntropy. It holds for a value of at least 8 characters with a letter and a
digit in it. Labels such as password: "Password" have no digit. The second field
of a form has one, as in password = password2, so names like that have to reach
the higher threshold.

Some names only look like that of a secret. The ARN of a secret at AWS says
where it is kept, and every reference to a .NET assembly has a PublicKeyToken.
The pattern has an alternative for them, which starts before the name does or
comes first and so wins, and the allowlist of the rule drops what it finds.

command-password and url-password are a last resort, because a token with a
prefix has a rule of its own wherever it is written, and the rules for database
URLs report the whole URL. A password may have an @ in it, so the last one
before the host counts. The host ends at a slash, a question mark, or a hash
sign, and an @ behind that belongs to the query. git and PostgreSQL also take a
password with a question mark or a hash sign in it. The pattern reads a URL
that way if it finds no password otherwise. url-password also reads the form of
the Go driver for MySQL, app:s3cret@tcp(db:3306)/app.

A URL without a password can look like one with it if there is an @ further
back, as in jdbc:sqlserver://db:1433;user=sa;password=p@ssw0rd. So the
allowlists drop what has a parameter before its first @, and what starts with a
port and a separator. The tag of a pinned image, docker://node:22@sha256:...,
has an alternative in the pattern like the names above.

Documentation is full of commands and URLs, and it says api_token or
MyPassword where the reader has to put in something else. So both rules
drop such a description. password = "my_password" is another matter, because
there it is the password.

Key exports:
  RegisterBuiltins - loads all built-in rules into a Registry

Connects to:
  rules/assignment.go - builds the patterns that go by a name
  rules/registry.go - receives each Rule via Register()
  cli/scan.go - calls RegisterBuiltins before a scan
  cli/config.go - calls RegisterBuiltins to list available rules
*/

package rules

import (
	"regexp"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	minWordEntropy  = 3.0
	minMixedEntropy = 2.5

	restOfKeyLine = `(?:[^\-'"]|-[^\-'"])*`

	uuid = `[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`
	jwt  = `eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+`

	startOfHost = "(?:[\\w\\[${%</'\"`]|#\\{|\\\\[(\"])"

	passwordNames      = `password|passwd|pwd|passphrase`
	prefixedNames      = `(?:admin|db|key|mail|root|smtp|store)_?pass`
	shortPasswordNames = `(?:\b|_|admin|db|key|mail|require|root|smtp|store|` +
		`user)pass|(?-i:[a-z]Pass)`
)

var (
	shellVariable     = regexp.MustCompile(`^\$[a-zA-Z_]+\d*$`)
	parameterBeforeAt = regexp.MustCompile(`^[^@]*[?#,;&][\w.\-]{2,}=`)
	description       = regexp.MustCompile(
		`^(?i:(?:[a-z]+[_\- ])*(?:password|secret|token|key)` +
			`(?:[_\- ][a-z]+)*)$|` +
			`^[a-zA-Z][a-z]*(?:[A-Z][a-z]+)*(?:Password|Secret|Token|Key)$`,
	)

	noLogin = types.Allowlist{Values: []*regexp.Regexp{parameterBeforeAt}}
)

func ptr(f float64) *float64 { return &f }

func RegisterBuiltins(reg *Registry) {
	for _, r := range builtinRules {
		reg.Register(r)
	}
}

var builtinRules = []*types.Rule{
	{
		ID:          "aws-access-key-id",
		Description: "AWS Access Key ID",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"AKIA", "ABIA", "ACCA", "ASIA"},
		Pattern: regexp.MustCompile(
			`\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "aws-secret-access-key",
		Description: "AWS Secret Access Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"aws_secret", "secret_access", "secretaccess"},
		Pattern: assigned(
			`(?:aws_secret(?:_access)?(?:_key)?|secret_?access(?:_?key)?)`,
			`[a-zA-Z0-9/+=]{40}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "aws-session-token",
		Description: "AWS Session Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"aws_session_token"},
		Pattern:     assigned(`aws_session_token`, `[a-zA-Z0-9/+=]{100,}`),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-pat-fine",
		Description: "GitHub Fine-Grained Personal Access Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"github_pat_"},
		Pattern: regexp.MustCompile(
			`\b(github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-pat-classic",
		Description: "GitHub Personal Access Token (Classic)",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"ghp_"},
		Pattern: regexp.MustCompile(
			`\b(ghp_[a-zA-Z0-9]{36})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-oauth-token",
		Description: "GitHub OAuth Access Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"gho_"},
		Pattern: regexp.MustCompile(
			`\b(gho_[a-zA-Z0-9]{36})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-app-token",
		Description: "GitHub App Installation Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"ghs_"},
		Pattern: regexp.MustCompile(
			`\b(ghs_(?:[0-9]+_` + jwt + `|[a-zA-Z0-9]{36}\b))`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-refresh-token",
		Description: "GitHub Refresh Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"ghr_"},
		Pattern: regexp.MustCompile(
			`\b(ghr_[a-zA-Z0-9]{36,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "gitlab-pat",
		Description: "GitLab Personal Access Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"glpat-"},
		Pattern: regexp.MustCompile(
			`\b(glpat-[a-zA-Z0-9\-_]{20,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "gitlab-pipeline-trigger",
		Description: "GitLab Pipeline Trigger Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"glptt-"},
		Pattern: regexp.MustCompile(
			`\b(glptt-[a-zA-Z0-9]{40})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "gitlab-runner-token",
		Description: "GitLab Runner Registration Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"glrt-"},
		Pattern: regexp.MustCompile(
			`\b(glrt-[a-zA-Z0-9\-_]{20,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "gcp-api-key",
		Description: "Google Cloud Platform API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"AIza"},
		Pattern: regexp.MustCompile(
			`\b(AIza[0-9A-Za-z\-_]{35})` + endOfKey,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "gcp-service-account",
		Description: "GCP Service Account Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"service_account", "private_key_id"},
		Pattern: regexp.MustCompile(
			`"type"\s*:\s*"service_account"`,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "gcp-oauth-client-secret",
		Description: "Google OAuth Client Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"GOCSPX-"},
		Pattern: regexp.MustCompile(
			`\b(GOCSPX-[a-zA-Z0-9\-_]{28})` + endOfKey,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "azure-client-secret",
		Description: "Azure Active Directory Client Secret",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"azure", "client_secret"},
		Pattern: assigned(
			`(?:client_secret|azure[_.]?secret)`,
			`[a-zA-Z0-9~._\-]{34,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "azure-storage-key",
		Description: "Azure Storage Account Access Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"AccountKey="},
		Pattern: regexp.MustCompile(
			`AccountKey=([a-zA-Z0-9+/]{86}==)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "azure-connection-string",
		Description: "Azure SQL Connection String",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"Server=tcp:", ".database.windows.net"},
		Pattern: regexp.MustCompile(
			`(?i)Server=tcp:[^;'"]+\.database\.windows\.net[^'"]*;` +
				`\s*(?:Password|Pwd)=(?:` +
				`(\{(?:[^}]|\}\})+\})(?:[;'"\s]|$)|((?:[^;'"]|'\w)+))`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "slack-bot-token",
		Description: "Slack Bot Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"xoxb-"},
		Pattern: regexp.MustCompile(
			`\b(xoxb-[0-9]{10,13}-[0-9]{10,13}-` +
				`[a-zA-Z0-9]{24,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "slack-user-token",
		Description: "Slack User Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"xoxp-"},
		Pattern: regexp.MustCompile(
			`\b(xoxp-[0-9]{10,13}-[0-9]{10,13}-` +
				`[0-9]{10,13}-[a-f0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "slack-webhook",
		Description: "Slack Webhook URL",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"hooks.slack.com"},
		Pattern: regexp.MustCompile(
			`(https://hooks\.slack\.com/services/` +
				`T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[a-zA-Z0-9]{24})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "slack-app-token",
		Description: "Slack App-Level Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"xapp-"},
		Pattern: regexp.MustCompile(
			`\b(xapp-[0-9]-[A-Z0-9]{10,}-` +
				`[0-9]{10,}-[a-zA-Z0-9]{64})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "stripe-live-secret",
		Description: "Stripe Live Secret Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"sk_live_"},
		Pattern: regexp.MustCompile(
			`\b(sk_live_[a-zA-Z0-9]{24,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "stripe-live-restricted",
		Description: "Stripe Live Restricted Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"rk_live_"},
		Pattern: regexp.MustCompile(
			`\b(rk_live_[a-zA-Z0-9]{24,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "stripe-test-secret",
		Description: "Stripe Test Secret Key",
		Severity:    types.SeverityLow,
		Keywords:    []string{"sk_test_"},
		Pattern: regexp.MustCompile(
			`\b(sk_test_[a-zA-Z0-9]{24,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "stripe-webhook-secret",
		Description: "Stripe Webhook Signing Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"whsec_"},
		Pattern: regexp.MustCompile(
			`\b(whsec_[a-zA-Z0-9]{32,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "twilio-api-key",
		Description: "Twilio API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"SK", "twilio"},
		Pattern: regexp.MustCompile(
			`\b(SK[0-9a-fA-F]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "twilio-account-sid",
		Description: "Twilio Account SID",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"twilio", "AC"},
		Pattern: regexp.MustCompile(
			`\b(AC[0-9a-fA-F]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "sendgrid-api-key",
		Description: "SendGrid API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"SG."},
		Pattern: regexp.MustCompile(
			`\b(SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43})` +
				endOfKey,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "mailchimp-api-key",
		Description: "Mailchimp API Key",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"mailchimp", "-us"},
		Pattern: regexp.MustCompile(
			`\b([0-9a-f]{32}-us[0-9]{1,2})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "shopify-access-token",
		Description: "Shopify Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"shpat_"},
		Pattern: regexp.MustCompile(
			`\b(shpat_[a-fA-F0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "shopify-custom-app",
		Description: "Shopify Custom App Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"shpca_"},
		Pattern: regexp.MustCompile(
			`\b(shpca_[a-fA-F0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "shopify-private-app",
		Description: "Shopify Private App Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"shppa_"},
		Pattern: regexp.MustCompile(
			`\b(shppa_[a-fA-F0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "shopify-shared-secret",
		Description: "Shopify Shared Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"shpss_"},
		Pattern: regexp.MustCompile(
			`\b(shpss_[a-fA-F0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "npm-access-token",
		Description: "NPM Access Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"npm_"},
		Pattern: regexp.MustCompile(
			`\b(npm_[a-zA-Z0-9]{36})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "pypi-api-token",
		Description: "PyPI API Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"pypi-"},
		Pattern: regexp.MustCompile(
			`\b(pypi-[a-zA-Z0-9\-_]{100,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "rubygems-api-key",
		Description: "RubyGems API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"rubygems_"},
		Pattern: regexp.MustCompile(
			`\b(rubygems_[a-f0-9]{48})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "docker-hub-pat",
		Description: "Docker Hub Personal Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dckr_pat_"},
		Pattern: regexp.MustCompile(
			`\b(dckr_pat_[a-zA-Z0-9\-_]{27,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "jwt-token",
		Description: "JSON Web Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"eyJ"},
		Pattern: regexp.MustCompile(
			`\b(eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+` +
				`\.[a-zA-Z0-9\-_]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "ssh-private-key-rsa",
		Description: "RSA Private Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN RSA PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN RSA PRIVATE KEY-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "ssh-private-key-openssh",
		Description: "OpenSSH Private Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN OPENSSH PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN OPENSSH PRIVATE KEY-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "ssh-private-key-ec",
		Description: "EC Private Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN EC PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN EC PRIVATE KEY-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "ssh-private-key-dsa",
		Description: "DSA Private Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN DSA PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN DSA PRIVATE KEY-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "pgp-private-key",
		Description: "PGP Private Key Block",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN PGP PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN PGP PRIVATE KEY BLOCK-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "private-key-pkcs8",
		Description: "PKCS8 Private Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"BEGIN PRIVATE KEY"},
		Pattern: regexp.MustCompile(
			`-----BEGIN PRIVATE KEY-----` + restOfKeyLine,
		),
		SecretType: types.SecretTypePrivateKey,
	},
	{
		ID:          "generic-password",
		Description: "Password in Assignment",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pass", "pwd"},
		Pattern: regexp.MustCompile(
			assignedPair(passwordNames+`|`+shortPasswordNames) + `|` +
				assignedText(passwordNames+`|`+prefixedNames, 8) + `|` +
				passwordForms(passwordNames) + `|` +
				assignedWord(passwordNames+`|`+shortPasswordNames),
		),
		SecretGroup:  1,
		Entropy:      ptr(minWordEntropy),
		MixedEntropy: ptr(minMixedEntropy),
		SecretType:   types.SecretTypePassword,
	},
	{
		ID:          "command-password",
		Description: "Password in Command",
		Severity:    types.SeverityHigh,
		Keywords: []string{
			"identified", "convertto-securestring", "passwd", "bundle_",
			"curl", "mysql", "mariadb", "sshpass", "login", "mongosh",
			"sqlcmd", "redis-cli", "ldap",
		},
		Pattern:      regexp.MustCompile(passwordCommands(8)),
		SecretGroup:  1,
		Entropy:      ptr(minWordEntropy),
		MixedEntropy: ptr(minMixedEntropy),
		LastResort:   true,
		Allowlist: types.Allowlist{Values: []*regexp.Regexp{
			shellVariable,
			description,
			regexp.MustCompile(`^(?://|[\d.]+(?::[\d.]+)+$)`),
		}},
		SecretType: types.SecretTypePassword,
	},
	{
		ID:          "url-password",
		Description: "Password in URL",
		Severity:    types.SeverityHigh,
		Keywords: []string{
			"://", "@tcp", "@unix", "@(", "@/", "jdbc:oracle:",
		},
		Pattern: regexp.MustCompile(
			`(?i)\b[a-z][\w+.\-]*://(?:[^\s/:]+:[\w.\-]+@sha\d+:|` +
				`[^\s/:'"<>{}\[\]]*:(?:([^\s/?#'"<>{}\[\]]+)|` +
				`([^\s/'"<>{}\[\]]+))@` + startOfHost + `)|` +
				`\bjdbc:oracle:\w+:[^\s/@'"]+/([^\s/'"<>{}\[\]]+)@|` +
				`\b[\w.\-]+:([^\s/'"<>{}\[\]]+)@(?:tcp|unix)[(/]|` +
				"(?:^|[\\s='\"`])[\\w.\\-]+:([^\\s/'\"<>{}\\[\\]]+)@" +
				"(?:\\(|/[\\w?'\"`])",
		),
		SecretGroup:  1,
		Entropy:      ptr(minWordEntropy),
		MixedEntropy: ptr(minMixedEntropy),
		LastResort:   true,
		Allowlist: types.Allowlist{Values: []*regexp.Regexp{
			shellVariable,
			description,
			parameterBeforeAt,
			regexp.MustCompile("^(?:\\d+|\\$\\w+)[?#,;&|()\\\\`]"),
			regexp.MustCompile(`@sha\d+:$`),
		}},
		SecretType: types.SecretTypePassword,
	},
	{
		ID:          "generic-secret",
		Description: "Secret in Assignment",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"secret"},
		Pattern: regexp.MustCompile(
			assignedSecret(`secret(?:[_-]?key)?`, 8) +
				`|\barn:[\w\-:]*:secret:\S*`,
		),
		SecretGroup: 1,
		Entropy:     ptr(minWordEntropy),
		Allowlist: types.Allowlist{Values: []*regexp.Regexp{
			regexp.MustCompile(`^arn:`),
		}},
		SecretType: types.SecretTypePassword,
	},
	{
		ID:          "generic-api-key",
		Description: "API Key in Assignment",
		Severity:    types.SeverityHigh,
		Keywords: []string{
			"api_key", "api-key", "apikey",
			"api_secret", "api-secret", "apisecret",
		},
		Pattern: regexp.MustCompile(
			assignedSecret(`api[_-]?(?:key|secret)`, 16),
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "generic-token",
		Description: "Token in Assignment",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"token", "bearer"},
		Pattern: regexp.MustCompile(
			`(?i:publickeytoken\W+\w*)|` +
				assignedSecret(`token|bearer`, 16) +
				`|(?i:\bbearer\s+([\w\-.~+/=]*[0-9][\w\-.~+/=]*))`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		Allowlist: types.Allowlist{Values: []*regexp.Regexp{
			regexp.MustCompile(`(?i)^publickeytoken`),
		}},
		SecretType: types.SecretTypeToken,
	},
	{
		ID:          "postgres-connection",
		Description: "PostgreSQL Connection String",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"postgres://", "postgresql://"},
		Pattern: regexp.MustCompile(
			`(postgres(?:ql)?://[^\s'"}{]+:` +
				`[^\s'"}{@]+@[^\s'"}{]+)`,
		),
		SecretGroup: 1,
		Allowlist:   noLogin,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "mysql-connection",
		Description: "MySQL Connection String",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"mysql://"},
		Pattern: regexp.MustCompile(
			`(mysql://[^\s'"}{]+:[^\s'"}{@]+@[^\s'"}{]+)`,
		),
		SecretGroup: 1,
		Allowlist:   noLogin,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "mongodb-connection",
		Description: "MongoDB Connection String",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"mongodb+srv://", "mongodb://"},
		Pattern: regexp.MustCompile(
			`(mongodb(?:\+srv)?://[^\s'"}{]+:` +
				`[^\s'"}{@]+@[^\s'"}{]+)`,
		),
		SecretGroup: 1,
		Allowlist:   noLogin,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "redis-connection",
		Description: "Redis Connection String",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"redis://", "rediss://"},
		Pattern: regexp.MustCompile(
			`(rediss?://[^\s'"}{]*:[^\s'"}{@]+@[^\s'"}{]+)`,
		),
		SecretGroup: 1,
		Allowlist:   noLogin,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "firebase-url",
		Description: "Firebase Database URL with Auth",
		Severity:    types.SeverityHigh,
		Keywords:    []string{".firebaseio.com"},
		Pattern: regexp.MustCompile(
			`(https://[a-z0-9\-]+\.firebaseio\.com[^\s'"]*` +
				`auth=[^\s'"&]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "hashicorp-vault-token",
		Description: "HashiCorp Vault Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"hvs.", "hvb.", "hvr."},
		Pattern: regexp.MustCompile(
			`\b(hv[sbr]\.[a-zA-Z0-9\-_]{24,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "hashicorp-terraform-token",
		Description: "HashiCorp Terraform Cloud Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"atlasv1"},
		Pattern: regexp.MustCompile(
			`\b([a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9\-_]{60,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "datadog-api-key",
		Description: "Datadog API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"datadog", "dd_api", "dd-api", "ddapi"},
		Pattern: assigned(
			`(?:datadog|dd)[\s_-]*api[\s_-]*key`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "newrelic-license-key",
		Description: "New Relic License Key",
		Severity:    types.SeverityMedium,
		Keywords: []string{
			"relic", "nr_license", "nr-license", "nrlicense",
			"nr_insert", "nr-insert", "nrinsert",
		},
		Pattern: assigned(
			`(?:new[\s_-]*relic|nr)[\s_-]*(?:license|insert)[\s_-]*key`,
			`[a-f0-9]{40}|NRII-[a-zA-Z0-9\-_]{25,32}|`+
				`(?:[a-f0-9]{32}|eu01xx[a-f0-9]{26})FFFFNRAL`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:                 "telegram-bot-token",
		Description:        "Telegram Bot Token",
		Severity:           types.SeverityHigh,
		Keywords:           []string{"telegram", "bot"},
		KeywordsAreContext: true,
		Pattern: regexp.MustCompile(
			`(?:\b|bot)([0-9]{8,10}:[A-Za-z0-9_\-]{35})` +
				`(?:[^A-Za-z0-9_\-]|$)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:                 "discord-bot-token",
		Description:        "Discord Bot Token",
		Severity:           types.SeverityHigh,
		Keywords:           []string{"discord"},
		KeywordsAreContext: true,
		Pattern: regexp.MustCompile(
			`\b([MN][A-Za-z0-9]{23,}\.` +
				`[A-Za-z0-9\-_]{6}\.` +
				`[A-Za-z0-9\-_]{27,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "discord-webhook",
		Description: "Discord Webhook URL",
		Severity:    types.SeverityMedium,
		Keywords: []string{
			"discord.com/api/webhooks",
			"discordapp.com/api/webhooks",
		},
		Pattern: regexp.MustCompile(
			`(https://discord(?:app)?\.com/api/webhooks/` +
				`[0-9]+/[a-zA-Z0-9\-_]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "heroku-api-key",
		Description: "Heroku API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"heroku"},
		Pattern: assigned(
			`heroku[\s_-]*api[\s_-]*key`,
			uuid+`|HRKU-AA[a-zA-Z0-9\-_]{58}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "supabase-service-key",
		Description: "Supabase Service Role Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"supabase"},
		Pattern: assigned(
			`supabase[\s_-]*service[\s_-]*(?:role[\s_-]*)?(?:key)?`, jwt,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "digitalocean-pat",
		Description: "DigitalOcean Personal Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dop_v1_"},
		Pattern: regexp.MustCompile(
			`\b(dop_v1_[a-f0-9]{64})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "digitalocean-oauth",
		Description: "DigitalOcean OAuth Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"doo_v1_"},
		Pattern: regexp.MustCompile(
			`\b(doo_v1_[a-f0-9]{64})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "digitalocean-refresh-token",
		Description: "DigitalOcean Refresh Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dor_v1_"},
		Pattern: regexp.MustCompile(
			`\b(dor_v1_[a-f0-9]{64})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "linear-api-key",
		Description: "Linear API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"lin_api_"},
		Pattern: regexp.MustCompile(
			`\b(lin_api_[a-zA-Z0-9]{40})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "openai-api-key",
		Description: "OpenAI API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sk-"},
		Pattern: regexp.MustCompile(
			`\b(sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "openai-api-key-project",
		Description: "OpenAI Project API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sk-proj-"},
		Pattern: regexp.MustCompile(
			`\b(sk-proj-[a-zA-Z0-9\-_]{80,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "anthropic-api-key",
		Description: "Anthropic API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sk-ant-"},
		Pattern: regexp.MustCompile(
			`\b(sk-ant-[a-zA-Z0-9\-_]{80,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "age-secret-key",
		Description: "Age Encryption Secret Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"AGE-SECRET-KEY-"},
		Pattern: regexp.MustCompile(
			`\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypePrivateKey,
	},
	{
		ID:          "vault-batch-token",
		Description: "Vault Batch Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"hvb."},
		Pattern: regexp.MustCompile(
			`\b(hvb\.[a-zA-Z0-9\-_]{100,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "doppler-token",
		Description: "Doppler Service Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dp.st."},
		Pattern: regexp.MustCompile(
			`\b(dp\.st\.(?:[a-z0-9\-_]{2,35}\.)?[a-zA-Z0-9]{40,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "infracost-api-key",
		Description: "Infracost API Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"ico-"},
		Pattern: regexp.MustCompile(
			`\b(ico-[a-zA-Z0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "prefect-api-token",
		Description: "Prefect API Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"pnu_"},
		Pattern: regexp.MustCompile(
			`\b(pnu_[a-zA-Z0-9]{36})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "pulumi-access-token",
		Description: "Pulumi Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pul-"},
		Pattern: regexp.MustCompile(
			`\b(pul-[a-f0-9]{40})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "databricks-token",
		Description: "Databricks Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dapi"},
		Pattern: regexp.MustCompile(
			`\b(dapi[a-f0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "confluent-api-key",
		Description: "Confluent Access Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"confluent"},
		Pattern: assigned(
			`confluent[\s_-]*(?:api[\s_-]*)?(?:key|secret)`,
			`[a-zA-Z0-9]{16}|[a-zA-Z0-9+/]{64}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "grafana-api-key",
		Description: "Grafana API Key or Service Account Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"glsa_", "eyJrIjoi"},
		Pattern: regexp.MustCompile(
			`\b(glsa_[a-zA-Z0-9]{32}_[a-f0-9]{8}\b|` +
				`eyJrIjoi[a-zA-Z0-9+/]{60,}={0,2})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "grafana-cloud-token",
		Description: "Grafana Cloud API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"glc_"},
		Pattern: regexp.MustCompile(
			`\b(glc_[a-zA-Z0-9\-_+/=]{32,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "cloudflare-api-key",
		Description: "Cloudflare API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"cloudflare"},
		Pattern: assigned(
			`cloudflare[\s_-]*(?:api[\s_-]*)?key`, `[a-f0-9]{37}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "cloudflare-api-token",
		Description: "Cloudflare API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"cloudflare"},
		Pattern: assigned(
			`cloudflare[\s_-]*(?:api[\s_-]*)?token`, `[a-zA-Z0-9_\-]{40}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "huggingface-token",
		Description: "Hugging Face Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"hf_"},
		Pattern: regexp.MustCompile(
			`\b(hf_[a-zA-Z0-9]{34,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "vercel-token",
		Description: "Vercel Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"vercel"},
		Pattern: assigned(
			`vercel[\s_-]*(?:api[\s_-]*)?token`, `[a-zA-Z0-9]{24}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "netlify-token",
		Description: "Netlify Personal Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"nfp_"},
		Pattern: regexp.MustCompile(
			`\b(nfp_[a-zA-Z0-9_]{36,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "postman-api-key",
		Description: "Postman API Key",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"PMAK-"},
		Pattern: regexp.MustCompile(
			`\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "figma-pat",
		Description: "Figma Personal Access Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"figd_"},
		Pattern: regexp.MustCompile(
			`\b(figd_[a-zA-Z0-9\-_]{40,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "flyio-token",
		Description: "Fly.io Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"fo1_"},
		Pattern: regexp.MustCompile(
			`\b(fo1_[a-zA-Z0-9_\-]{40,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "planetscale-token",
		Description: "PlanetScale Service Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pscale_tkn_"},
		Pattern: regexp.MustCompile(
			`\b(pscale_tkn_[a-zA-Z0-9\-_]{40,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "planetscale-password",
		Description: "PlanetScale Database Password",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"pscale_pw_"},
		Pattern: regexp.MustCompile(
			`\b(pscale_pw_[a-zA-Z0-9\-_]{40,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypePassword,
	},
	{
		ID:          "replicate-api-token",
		Description: "Replicate API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"r8_"},
		Pattern: regexp.MustCompile(
			`\b(r8_[a-zA-Z0-9]{37,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "sentry-auth-token",
		Description: "Sentry Auth Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sntrys_"},
		Pattern: regexp.MustCompile(
			`\b(sntrys_[a-zA-Z0-9\-_+/=]{60,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "atlassian-api-token",
		Description: "Atlassian/Jira API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"ATATT"},
		Pattern: regexp.MustCompile(
			`\b(ATATT[a-zA-Z0-9\-_=]{50,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "mapbox-public-token",
		Description: "Mapbox Public Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"pk.eyJ"},
		Pattern: regexp.MustCompile(
			`\b(pk\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "mapbox-secret-token",
		Description: "Mapbox Secret Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sk.eyJ"},
		Pattern: regexp.MustCompile(
			`\b(sk\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "render-api-key",
		Description: "Render API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"rnd_"},
		Pattern: regexp.MustCompile(
			`\b(rnd_[a-zA-Z0-9]{32,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "facebook-app-secret",
		Description: "Facebook/Meta App Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"facebook", "fb_", "fb-", "fbapp", "fbsecret"},
		Pattern: assigned(
			`(?:facebook|fb)[\s_-]*(?:app[\s_-]*)?secret`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:                 "twitter-api-key",
		Description:        "Twitter/X API Key",
		Severity:           types.SeverityHigh,
		Keywords:           []string{"twitter", "x_api_key"},
		KeywordsAreContext: true,
		Pattern: assigned(
			`(?:twitter|x)[\s_-]*(?:api[\s_-]*)?(?:key|secret)`,
			`[a-zA-Z0-9]{25,50}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "discord-client-secret",
		Description: "Discord Client Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"discord"},
		Pattern: assigned(
			`discord[\s_-]*client[\s_-]*secret`, `[a-zA-Z0-9\-_]{32}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "okta-api-token",
		Description: "Okta API Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"okta", "ssws"},
		Pattern: assigned(
			`(?:okta[\s_-]*(?:api[\s_-]*)?token|\bSSWS)`,
			`[a-zA-Z0-9\-_]{30,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:                 "launchdarkly-sdk-key",
		Description:        "LaunchDarkly SDK Key",
		Severity:           types.SeverityMedium,
		Keywords:           []string{"launchdarkly", "launch_darkly"},
		KeywordsAreContext: true,
		Pattern:            regexp.MustCompile(`\b(sdk-` + uuid + `)\b`),
		SecretGroup:        1,
		SecretType:         types.SecretTypeAPIKey,
	},
	{
		ID:                 "launchdarkly-api-key",
		Description:        "LaunchDarkly API Key",
		Severity:           types.SeverityHigh,
		Keywords:           []string{"launchdarkly", "launch_darkly"},
		KeywordsAreContext: true,
		Pattern:            regexp.MustCompile(`\b(api-` + uuid + `)\b`),
		SecretGroup:        1,
		SecretType:         types.SecretTypeAPIKey,
	},
	{
		ID:          "algolia-api-key",
		Description: "Algolia API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"algolia"},
		Pattern: assigned(
			`algolia[\s_-]*(?:api[\s_-]*)?(?:key|secret)`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "alibaba-cloud-access-key",
		Description: "Alibaba Cloud Access Key ID",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"LTAI"},
		Pattern: regexp.MustCompile(
			`\b(LTAI[a-zA-Z0-9]{20})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "square-access-token",
		Description: "Square Production Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"sq0atp-"},
		Pattern: regexp.MustCompile(
			`\b(sq0atp-[a-zA-Z0-9\-_]{22})` + endOfKey,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "square-app-secret",
		Description: "Square Application Secret",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"sq0csp-"},
		Pattern: regexp.MustCompile(
			`\b(sq0csp-[a-zA-Z0-9\-_]{43})` + endOfKey,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "razorpay-key-id",
		Description: "Razorpay API Key ID",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"rzp_live_", "rzp_test_"},
		Pattern: regexp.MustCompile(
			`\b(rzp_(?:live|test)_[a-zA-Z0-9]{14})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "mailgun-api-key",
		Description: "Mailgun Private API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"mailgun"},
		Pattern: assigned(
			`mailgun[\s_-]*(?:api[\s_-]*)?key`,
			`key-[a-f0-9]{32}|[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "resend-api-key",
		Description: "Resend API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"re_"},
		Pattern: regexp.MustCompile(
			`\b(re_[a-zA-Z0-9]{8}_[a-zA-Z0-9]{24})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "groq-api-key",
		Description: "Groq API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"gsk_"},
		Pattern: regexp.MustCompile(
			`\b(gsk_[a-zA-Z0-9]{40,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "perplexity-api-key",
		Description: "Perplexity AI API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pplx-"},
		Pattern: regexp.MustCompile(
			`\b(pplx-[a-zA-Z0-9]{48})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "1password-service-account-token",
		Description: "1Password Service Account Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"ops_"},
		Pattern: regexp.MustCompile(
			`\b(ops_[a-zA-Z0-9+/=\-_]{43,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "github-actions-token",
		Description: "GitHub Actions Runtime Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"gha_"},
		Pattern: regexp.MustCompile(
			`\b(gha_[a-zA-Z0-9]{36})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "circleci-api-token",
		Description: "CircleCI Personal API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"CCIPAT_"},
		Pattern: regexp.MustCompile(
			`\b(CCIPAT_[a-zA-Z0-9_]{40,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "sonarqube-token",
		Description: "SonarQube / SonarCloud Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"squ_"},
		Pattern: regexp.MustCompile(
			`\b(squ_[a-f0-9]{40})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "posthog-project-api-key",
		Description: "PostHog Project API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"phc_"},
		Pattern: regexp.MustCompile(
			`\b(phc_[a-zA-Z0-9]{43,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "axiom-api-token",
		Description: "Axiom API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"xaat-"},
		Pattern: regexp.MustCompile(
			`\b(xaat-[a-zA-Z0-9\-]{36,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "dynatrace-api-token",
		Description: "Dynatrace API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dt0"},
		Pattern: regexp.MustCompile(
			`\b(dt0[a-z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "cloudinary-url",
		Description: "Cloudinary API URL with Credentials",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"cloudinary://"},
		Pattern: regexp.MustCompile(
			`(cloudinary://[0-9]+:[a-zA-Z0-9_\-]+@[a-z][a-z0-9_\-]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "firebase-fcm-server-key",
		Description: "Firebase Cloud Messaging Server Key",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"AAAA"},
		Pattern: regexp.MustCompile(
			`\b(AAAA[a-zA-Z0-9_\-]{7}:APA91[a-zA-Z0-9_\-]{100,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "microsoft-teams-webhook",
		Description: "Microsoft Teams Incoming Webhook URL",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"webhook.office.com"},
		Pattern: regexp.MustCompile(
			`(https://[a-zA-Z0-9\-]+\.webhook\.office\.com/webhookb2/` +
				uuid + `@` + uuid + `/IncomingWebhook/[a-zA-Z0-9/\-_]+)`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "hubspot-private-app-token",
		Description: "HubSpot Private App Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pat-"},
		Pattern: regexp.MustCompile(
			`\b(pat-[a-z]{2}[0-9]-` + uuid + `)\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "planetscale-deploy-token",
		Description: "PlanetScale Deploy Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pscale_deploy_"},
		Pattern: regexp.MustCompile(
			`\b(pscale_deploy_[a-zA-Z0-9\-_]{40,})`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "doppler-cli-token",
		Description: "Doppler CLI Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"dp.ct."},
		Pattern: regexp.MustCompile(
			`\b(dp\.ct\.[a-zA-Z0-9]{40,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "brevo-api-key",
		Description: "Brevo (Sendinblue) API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"xkeysib-"},
		Pattern: regexp.MustCompile(
			`\b(xkeysib-[a-f0-9]{32,}-[a-zA-Z0-9_]{8,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "neon-database-url",
		Description: "Neon Database Connection String",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"neon.tech"},
		Pattern: regexp.MustCompile(
			`(postgres(?:ql)?://[^\s'"}{]+:[^\s'"}{@]+@[^\s'"}{]*neon\.tech/[^\s'"}{]+)`,
		),
		SecretGroup: 1,
		Allowlist:   noLogin,
		SecretType:  types.SecretTypeConnectionString,
	},
	{
		ID:          "braintree-access-token",
		Description: "Braintree Production Access Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"access_token$production$"},
		Pattern: regexp.MustCompile(
			`\b(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "bitbucket-access-token",
		Description: "Bitbucket HTTP Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"ATBB"},
		Pattern: regexp.MustCompile(
			`\b(ATBB[a-zA-Z0-9]{32,})\b`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "turso-auth-token",
		Description: "Turso Database Auth Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"turso"},
		Pattern:     assigned(`turso[\s_-]*(?:auth[\s_-]*)?token`, jwt),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "twilio-auth-token",
		Description: "Twilio Auth Token",
		Severity:    types.SeverityCritical,
		Keywords:    []string{"twilio"},
		Pattern: assigned(
			`twilio[\s_-]*auth[\s_-]*token`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "pagerduty-api-key",
		Description: "PagerDuty API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"pagerduty", "pager_duty", "pager-duty"},
		Pattern: assigned(
			`pager[\s_-]*duty[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9_\-+]{20,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "snyk-api-token",
		Description: "Snyk API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"snyk"},
		Pattern:     assigned(`snyk[\s_-]*(?:api[\s_-]*)?token`, uuid),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "honeycomb-api-key",
		Description: "Honeycomb API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"honeycomb"},
		Pattern: assigned(
			`honeycomb[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9]{22,64}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "segment-write-key",
		Description: "Segment Write Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"segment"},
		Pattern: assigned(
			`segment[\s_-]*write[\s_-]*key`, `[a-zA-Z0-9]{32,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "rollbar-access-token",
		Description: "Rollbar Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"rollbar"},
		Pattern: assigned(
			`rollbar[\s_-]*(?:access[\s_-]*)?token`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "zendesk-api-token",
		Description: "Zendesk API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"zendesk"},
		Pattern: assigned(
			`zendesk[\s_-]*(?:api[\s_-]*)?token`, `[a-zA-Z0-9]{40,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "hetzner-api-token",
		Description: "Hetzner Cloud API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"hetzner"},
		Pattern: assigned(
			`hetzner[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9]{64}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "linode-api-token",
		Description: "Linode API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"linode"},
		Pattern: assigned(
			`linode[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9]{64}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "vultr-api-key",
		Description: "Vultr API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"vultr"},
		Pattern: assigned(
			`vultr[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9]{36}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "buildkite-api-token",
		Description: "Buildkite API Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"buildkite"},
		Pattern: assigned(
			`buildkite[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9\-_]{20,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "mixpanel-secret",
		Description: "Mixpanel Project Secret",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"mixpanel"},
		Pattern: assigned(
			`mixpanel[\s_-]*(?:api[\s_-]*)?secret`, `[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "freshdesk-api-key",
		Description: "Freshdesk API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"freshdesk"},
		Pattern: assigned(
			`freshdesk[\s_-]*(?:api[\s_-]*)?key`, `[a-zA-Z0-9]{20,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "elastic-api-key",
		Description: "Elasticsearch API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"elastic"},
		Pattern: assigned(
			`elastic(?:search)?[\s_-]*(?:api[\s_-]*)?(?:key|token)`,
			`[a-zA-Z0-9+/=]{32,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "coinbase-api-key",
		Description: "Coinbase API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"coinbase"},
		Pattern: assigned(
			`coinbase[\s_-]*(?:api[\s_-]*)?(?:key|secret|token)`,
			`[a-zA-Z0-9_\-]{32,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "supabase-anon-key",
		Description: "Supabase Anonymous Key",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"supabase"},
		Pattern:     assigned(`supabase[\s_-]*anon[\s_-]*key`, jwt),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "ibm-cloud-api-key",
		Description: "IBM Cloud API Key",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"ibm"},
		Pattern: assigned(
			`ibm(?:cloud)?[\s_-]*(?:api[\s_-]*)?key`,
			`[a-zA-Z0-9_\-]{44}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeAPIKey,
	},
	{
		ID:          "upstash-rest-token",
		Description: "Upstash REST API Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"upstash"},
		Pattern: assigned(
			`upstash[\s_-]*(?:redis[\s_-]*)?(?:rest[\s_-]*)?token`,
			`[a-zA-Z0-9+/=_\-]{40,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "postmark-server-token",
		Description: "Postmark Server Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"postmark"},
		Pattern: assigned(
			`postmark[\s_-]*(?:server[\s_-]*)?(?:api[\s_-]*)?token`, uuid,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "contentful-delivery-token",
		Description: "Contentful Content Delivery API Token",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"contentful"},
		Pattern: assigned(
			`contentful[\s_-]*(?:delivery[\s_-]*)?(?:api[\s_-]*)?`+
				`(?:key|token)`,
			`[a-zA-Z0-9_\-]{43,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "intercom-access-token",
		Description: "Intercom Access Token",
		Severity:    types.SeverityHigh,
		Keywords:    []string{"intercom"},
		Pattern: assigned(
			`intercom[\s_-]*(?:access[\s_-]*)?(?:api[\s_-]*)?`+
				`(?:key|token)`,
			`[a-zA-Z0-9_\-=]{60,}`,
		),
		SecretGroup: 1,
		Entropy:     ptr(3.5),
		SecretType:  types.SecretTypeToken,
	},
	{
		ID:          "amplitude-api-key",
		Description: "Amplitude API Key",
		Severity:    types.SeverityMedium,
		Keywords:    []string{"amplitude"},
		Pattern: assigned(
			`amplitude[\s_-]*(?:api[\s_-]*)?(?:key|secret)`,
			`[a-f0-9]{32}`,
		),
		SecretGroup: 1,
		SecretType:  types.SecretTypeAPIKey,
	},
}
