/*
©AngelaMos | 2026
builtin_rules_test.go

Tests for the built-in rules as the detector applies them

A pattern that matches is not enough to report a secret: the keyword filter
has to select the rule, the value has to pass the entropy gate, and the filter
chain has to let it through. These tests send whole lines through
Detector.Detect and look at what comes out.

tokenShapes and assignedShapes describe what each provider issues, written
from the providers' documentation and not from the patterns. A shape such as
<ghp_{alnum:36}> expands to random values, and the part between < and > is the
secret the rule has to report, unless its entropy is too low for the rule. A new
rule needs a shape here.

Tests:
  Every built-in rule reports the tokens its provider issues, in full
  Provider keys are found in .env, YAML, JSON, Go, and Ruby assignments, and in
    declarations with a type
  The generic rules find literals in the same formats, with the exact value
  The generic rules read a type between the name and the value in a dozen
    languages, and do not take an XML attribute or another variable for one
  A password is reported up to its own closing quote, whatever other quotes and
    symbols it contains
  The generic rules ignore variables, function calls, and translated labels
  Connection strings whose password is filled in later are not reported
  A password in braces is reported with everything between them
  A private key written on one line is reported with its body, not the header alone
  Tokens in a fixed format are reported even when a part is a dictionary word
  Passwords that contain a dictionary word or a dot are reported, identifiers
    are not
  The entropy scan reports the value and leaves the variable name out
  The entropy scan leaves minified files out, and the rules search them
  Symbols count towards the entropy of a password
*/

package engine

import (
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

const samplesPerShape = 70

var alphabets = map[string]string{
	"digit":  "0123456789",
	"hex":    "0123456789abcdef",
	"HEX":    "0123456789ABCDEF",
	"lower":  "0123456789abcdefghijklmnopqrstuvwxyz",
	"upper":  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"base32": "234567ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"bech32": "023456789ACDEFGHJKLMNPQRSTUVWXYZ",
	"alnum": "0123456789abcdefghijklmnopqrstuvwxyz" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"url": "0123456789abcdefghijklmnopqrstuvwxyz" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ_-",
	"base64": "0123456789abcdefghijklmnopqrstuvwxyz" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ+/",
}

const (
	uuid = "{hex:8}-{hex:4}-{hex:4}-{hex:4}-{hex:12}"
	jwt  = "eyJ{url:33}.eyJ{url:60}.{url:43}"
)

var tokenShapes = map[string][]string{
	"aws-access-key-id": {
		"id = <AKIA{base32:16}>",
		"id = <ASIA{base32:16}>",
		"id = <ABIA{base32:16}>",
		"id = <ACCA{base32:16}>",
	},
	"github-pat-fine":    {"<github_pat_{alnum:22}_{alnum:59}>"},
	"github-pat-classic": {"<ghp_{alnum:36}>"},
	"github-oauth-token": {"<gho_{alnum:36}>"},
	"github-app-token": {
		"<ghs_{alnum:36}>",
		"<ghs_{digit:7}_eyJ{url:33}.eyJ{url:120}.{url:342}>",
	},
	"github-refresh-token":    {"<ghr_{alnum:76}>"},
	"github-actions-token":    {"<gha_{alnum:36}>"},
	"gitlab-pat":              {"<glpat-{url:20}>"},
	"gitlab-pipeline-trigger": {"<glptt-{hex:40}>"},
	"gitlab-runner-token":     {"<glrt-{url:20}>"},
	"gcp-api-key": {
		"<AIza{url:35}>",
		"https://maps.googleapis.com/maps/api/js?key=<AIza{url:35}>&v=3",
	},
	"gcp-service-account":     {`{<"type": "service_account">, "x": 1}`},
	"gcp-oauth-client-secret": {"<GOCSPX-{url:28}>"},
	"azure-storage-key": {
		"DefaultEndpointsProtocol=https;AccountName=acme;" +
			"AccountKey=<{base64:86}==>;EndpointSuffix=core.windows.net",
	},
	"azure-connection-string": {
		"Server=tcp:acme.database.windows.net,1433;Initial Catalog=app;" +
			"Persist Security Info=False;User ID=sa;" +
			"Password=<{alnum:16}>;MultipleActiveResultSets=False;",
		"Server=tcp:acme.database.windows.net;Password=<{alnum:16}>",
		"Driver={ODBC Driver 18 for SQL Server};" +
			"Server=tcp:acme.database.windows.net,1433;Uid=sa;" +
			"Pwd=<{{alnum:8};{alnum:7}!}>;Encrypt=yes;",
	},
	"slack-bot-token":  {"<xoxb-{digit:12}-{digit:13}-{alnum:24}>"},
	"slack-user-token": {"<xoxp-{digit:12}-{digit:12}-{digit:13}-{hex:32}>"},
	"slack-webhook": {
		"<https://hooks.slack.com/services/T{upper:8}/B{upper:10}/{alnum:24}>",
	},
	"slack-app-token":        {"<xapp-1-A{upper:10}-{digit:13}-{hex:64}>"},
	"stripe-live-secret":     {"<sk_live_{alnum:24}>", "<sk_live_{alnum:99}>"},
	"stripe-live-restricted": {"<rk_live_{alnum:24}>"},
	"stripe-test-secret":     {"<sk_test_{alnum:24}>"},
	"stripe-webhook-secret":  {"<whsec_{alnum:32}>"},
	"twilio-api-key":         {"<SK{hex:32}>"},
	"twilio-account-sid":     {"<AC{hex:32}>"},
	"sendgrid-api-key":       {"<SG.{url:22}.{url:43}>"},
	"mailchimp-api-key":      {"<{hex:32}-us{digit:2}>"},
	"shopify-access-token":   {"<shpat_{hex:32}>"},
	"shopify-custom-app":     {"<shpca_{hex:32}>"},
	"shopify-private-app":    {"<shppa_{hex:32}>"},
	"shopify-shared-secret":  {"<shpss_{hex:32}>"},
	"npm-access-token":       {"<npm_{alnum:36}>"},
	"pypi-api-token":         {"<pypi-AgEIcHlwaS5vcmc{url:160}>"},
	"rubygems-api-key":       {"<rubygems_{hex:48}>"},
	"docker-hub-pat":         {"<dckr_pat_{url:27}>"},
	"jwt-token":              {"<" + jwt + ">"},
	"ssh-private-key-rsa":    {"<-----BEGIN RSA PRIVATE KEY----->"},
	"ssh-private-key-openssh": {
		"<-----BEGIN OPENSSH PRIVATE KEY----->",
	},
	"ssh-private-key-ec":  {"<-----BEGIN EC PRIVATE KEY----->"},
	"ssh-private-key-dsa": {"<-----BEGIN DSA PRIVATE KEY----->"},
	"pgp-private-key":     {"<-----BEGIN PGP PRIVATE KEY BLOCK----->"},
	"private-key-pkcs8":   {"<-----BEGIN PRIVATE KEY----->"},
	"postgres-connection": {
		"<postgres://app:{alnum:16}@db.acme.io:5432/app>",
		"<postgresql://app:{alnum:16}@db/app>",
	},
	"mysql-connection": {"<mysql://app:{alnum:16}@db.acme.io:3306/app>"},
	"mongodb-connection": {
		"<mongodb://app:{alnum:16}@mongo.internal:27017/app>",
		"<mongodb+srv://app:{alnum:16}@c0.ab12c.mongodb.net/app>",
	},
	"redis-connection": {
		"<redis://default:{alnum:16}@cache.acme.io:6379/0>",
		"<redis://:{alnum:16}@cache.acme.io:6379/0>",
		"<rediss://default:{alnum:16}@cache.acme.io:6380/0>",
	},
	"neon-database-url": {
		"<postgresql://app:{alnum:16}@ep-cool-12.aws.neon.tech/app>",
	},
	"command-password": {
		"curl -u bob:<{alnum:7}4{alnum:8}> https://acme.io",
		"mysqldump -u root -p<{alnum:7}4{alnum:8}> app > app.sql",
	},
	"url-password": {
		"\turl = https://bob:<{alnum:16}>@git.acme.io/app.git",
		"amqp://app:<{alnum:16}>@mq.acme.io:5672/,amqp://b:x@mq2.acme.io",
		`SMTP_URL="smtps://bob@acme.io:<{alnum:7}@{alnum:8}>@[::1]:465"`,
		"postgresql+asyncpg://app:<{alnum:16}>@db/app",
		"redis+sentinel://:<{alnum:16}>@cache.acme.io:26379/0",
		`dsn := "app:<{alnum:16}>@tcp(db.acme.io:3306)/app?parseTime=true"`,
	},
	"cloudinary-url": {"<cloudinary://{digit:15}:{url:27}@acme>"},
	"firebase-url": {
		"<https://acme-default-rtdb.firebaseio.com/a.json?auth={alnum:40}>",
	},
	"firebase-fcm-server-key": {"<AAAA{url:7}:APA91b{url:134}>"},
	"microsoft-teams-webhook": {
		"<https://acme.webhook.office.com/webhookb2/" + uuid + "@" + uuid +
			"/IncomingWebhook/{hex:32}/" + uuid + ">",
	},
	"hashicorp-vault-token":     {"<hvs.{url:24}>", "<hvs.{url:91}>"},
	"vault-batch-token":         {"<hvb.{url:138}>"},
	"hashicorp-terraform-token": {"<{alnum:14}.atlasv1.{url:67}>"},
	"telegram-bot-token": {
		"TELEGRAM_TOKEN=<{digit:10}:AA{url:33}>",
		"https://api.telegram.org/bot<{digit:10}:AA{url:33}>/sendMessage",
	},
	"discord-bot-token": {"discord: <M{alnum:23}.{url:6}.{url:27}>"},
	"discord-webhook": {
		"<https://discord.com/api/webhooks/{digit:19}/{url:68}>",
		"<https://discordapp.com/api/webhooks/{digit:19}/{url:68}>",
	},
	"digitalocean-pat":           {"<dop_v1_{hex:64}>"},
	"digitalocean-oauth":         {"<doo_v1_{hex:64}>"},
	"digitalocean-refresh-token": {"<dor_v1_{hex:64}>"},
	"linear-api-key":             {"<lin_api_{alnum:40}>"},
	"openai-api-key":             {"<sk-{alnum:20}T3BlbkFJ{alnum:20}>"},
	"openai-api-key-project":     {"<sk-proj-{url:74}T3BlbkFJ{url:74}>"},
	"anthropic-api-key":          {"<sk-ant-api03-{url:93}AA>"},
	"age-secret-key":             {"<AGE-SECRET-KEY-1{bech32:58}>"},
	"doppler-token": {
		"<dp.st.{alnum:43}>", "<dp.st.prd_backend.{alnum:43}>",
	},
	"doppler-cli-token": {"<dp.ct.{alnum:43}>"},
	"infracost-api-key": {"<ico-{alnum:32}>"},
	"prefect-api-token": {"<pnu_{alnum:36}>"},
	"pulumi-access-token": {
		"<pul-{hex:40}>",
	},
	"databricks-token":         {"<dapi{hex:32}>"},
	"grafana-api-key":          {"<glsa_{alnum:32}_{hex:8}>"},
	"grafana-cloud-token":      {"<glc_eyJ{base64:97}==>"},
	"huggingface-token":        {"<hf_{alnum:34}>"},
	"netlify-token":            {"<nfp_{alnum:36}>"},
	"postman-api-key":          {"<PMAK-{hex:24}-{hex:34}>"},
	"figma-pat":                {"<figd_{url:40}>"},
	"flyio-token":              {"<fo1_{url:43}>"},
	"planetscale-token":        {"<pscale_tkn_{url:43}>"},
	"planetscale-password":     {"<pscale_pw_{url:43}>"},
	"planetscale-deploy-token": {"<pscale_deploy_{url:43}>"},
	"replicate-api-token":      {"<r8_{alnum:37}>"},
	"sentry-auth-token":        {"<sntrys_eyJ{base64:98}==_{base64:43}>"},
	"atlassian-api-token":      {"<ATATT3xFfGF0{url:170}={HEX:8}>"},
	"mapbox-public-token":      {"<pk.eyJ{url:80}.{url:22}>"},
	"mapbox-secret-token":      {"<sk.eyJ{url:80}.{url:22}>"},
	"render-api-key":           {"<rnd_{alnum:32}>"},
	"okta-api-token":           {"Authorization: SSWS <00{url:40}>"},
	"launchdarkly-sdk-key":     {"launchdarkly: <sdk-" + uuid + ">"},
	"launchdarkly-api-key":     {"launchdarkly: <api-" + uuid + ">"},
	"alibaba-cloud-access-key": {"<LTAI{alnum:20}>"},
	"square-access-token":      {"<sq0atp-{url:22}>"},
	"square-app-secret":        {"<sq0csp-{url:43}>"},
	"razorpay-key-id": {
		"<rzp_live_{alnum:14}>", "<rzp_test_{alnum:14}>",
	},
	"resend-api-key":     {"<re_{alnum:8}_{alnum:24}>"},
	"groq-api-key":       {"<gsk_{alnum:52}>"},
	"perplexity-api-key": {"<pplx-{alnum:48}>"},
	"1password-service-account-token": {
		"<ops_eyJ{base64:300}>",
	},
	"circleci-api-token":      {"<CCIPAT_{alnum:22}_{hex:40}>"},
	"sonarqube-token":         {"<squ_{hex:40}>"},
	"posthog-project-api-key": {"<phc_{alnum:43}>"},
	"axiom-api-token":         {"<xaat-" + uuid + ">"},
	"dynatrace-api-token":     {"<dt0c01.{base32:24}.{base32:64}>"},
	"hubspot-private-app-token": {
		"<pat-na1-" + uuid + ">", "<pat-eu1-" + uuid + ">",
	},
	"brevo-api-key": {"<xkeysib-{hex:64}-{alnum:16}>"},
	"braintree-access-token": {
		"<access_token$production${lower:16}${hex:32}>",
	},
	"bitbucket-access-token": {"<ATBB{alnum:32}>"},
}

var assignedShapes = map[string]map[string][]string{
	"aws-secret-access-key": {
		"AWS_SECRET_ACCESS_KEY": {"{base64:40}"},
	},
	"aws-session-token":   {"AWS_SESSION_TOKEN": {"{base64:300}=="}},
	"azure-client-secret": {"AZURE_CLIENT_SECRET": {"{alnum:3}8Q~{url:34}"}},
	"datadog-api-key": {
		"DD_API_KEY":      {"{hex:32}"},
		"DD-API-KEY":      {"{hex:32}"},
		"DATADOG_API_KEY": {"{hex:32}"},
	},
	"newrelic-license-key": {
		"NEW_RELIC_LICENSE_KEY": {
			"{hex:32}FFFFNRAL", "eu01xx{hex:26}FFFFNRAL", "{hex:40}",
		},
		"NEW-RELIC-LICENSE-KEY": {"{hex:32}FFFFNRAL"},
	},
	"heroku-api-key": {"HEROKU_API_KEY": {uuid, "HRKU-AA{url:58}"}},
	"supabase-service-key": {
		"SUPABASE_SERVICE_ROLE_KEY": {jwt},
		"SUPABASE_SERVICE_KEY":      {jwt},
		"supabaseServiceRoleKey":    {jwt},
	},
	"supabase-anon-key": {
		"SUPABASE_ANON_KEY": {jwt}, "supabaseAnonKey": {jwt},
	},
	"confluent-api-key": {
		"CONFLUENT_API_KEY":    {"{upper:16}"},
		"CONFLUENT_API_SECRET": {"{base64:64}"},
	},
	"cloudflare-api-key":   {"CLOUDFLARE_API_KEY": {"{hex:37}"}},
	"cloudflare-api-token": {"CLOUDFLARE_API_TOKEN": {"{url:40}"}},
	"vercel-token":         {"VERCEL_TOKEN": {"{alnum:24}"}},
	"facebook-app-secret":  {"FACEBOOK_APP_SECRET": {"{hex:32}"}},
	"twitter-api-key": {
		"TWITTER_API_KEY":    {"{alnum:25}"},
		"TWITTER_API_SECRET": {"{alnum:50}"},
	},
	"discord-client-secret": {"DISCORD_CLIENT_SECRET": {"{url:32}"}},
	"okta-api-token":        {"OKTA_API_TOKEN": {"00{url:40}"}},
	"algolia-api-key":       {"ALGOLIA_API_KEY": {"{hex:32}"}},
	"mailgun-api-key":       {"MAILGUN_API_KEY": {"key-{hex:32}"}},
	"turso-auth-token":      {"TURSO_AUTH_TOKEN": {jwt}},
	"twilio-auth-token":     {"TWILIO_AUTH_TOKEN": {"{hex:32}"}},
	"pagerduty-api-key": {
		"PAGERDUTY_API_KEY": {"u+{url:18}"},
		"PAGER_DUTY_TOKEN":  {"u+{url:18}"},
	},
	"snyk-api-token": {"SNYK_TOKEN": {uuid}},
	"honeycomb-api-key": {
		"HONEYCOMB_API_KEY": {"{alnum:22}", "{hex:32}"},
	},
	"segment-write-key":    {"SEGMENT_WRITE_KEY": {"{alnum:32}"}},
	"rollbar-access-token": {"ROLLBAR_ACCESS_TOKEN": {"{hex:32}"}},
	"zendesk-api-token":    {"ZENDESK_API_TOKEN": {"{alnum:40}"}},
	"hetzner-api-token":    {"HETZNER_API_TOKEN": {"{alnum:64}"}},
	"linode-api-token":     {"LINODE_TOKEN": {"{hex:64}"}},
	"vultr-api-key":        {"VULTR_API_KEY": {"{upper:36}"}},
	"buildkite-api-token":  {"BUILDKITE_API_TOKEN": {"bkua_{hex:40}"}},
	"mixpanel-secret":      {"MIXPANEL_API_SECRET": {"{hex:32}"}},
	"freshdesk-api-key":    {"FRESHDESK_API_KEY": {"{alnum:20}"}},
	"elastic-api-key":      {"ELASTIC_API_KEY": {"{base64:58}=="}},
	"coinbase-api-key":     {"COINBASE_API_SECRET": {"{alnum:32}"}},
	"ibm-cloud-api-key":    {"IBMCLOUD_API_KEY": {"{url:44}"}},
	"upstash-rest-token": {
		"UPSTASH_REDIS_REST_TOKEN": {"{base64:98}=="},
	},
	"postmark-server-token":     {"POSTMARK_SERVER_TOKEN": {uuid}},
	"contentful-delivery-token": {"CONTENTFUL_DELIVERY_TOKEN": {"{url:43}"}},
	"intercom-access-token": {
		"INTERCOM_ACCESS_TOKEN": {"dG9rO{alnum:54}="},
	},
	"amplitude-api-key": {"AMPLITUDE_API_KEY": {"{hex:32}"}},
	"generic-password":  {"DB_PASSWORD": {"{alnum:7}4{alnum:8}"}},
	"generic-secret":    {"SESSION_SECRET": {"{alnum:15}4{alnum:16}"}},
	"generic-api-key":   {"ACME_API_KEY": {"{alnum:11}4{alnum:12}"}},
	"generic-token": {
		"ACME_ACCESS_TOKEN": {"{alnum:11}4{alnum:12}"},
	},
}

var assignments = map[string]string{
	"env":         "NAME=<VALUE>",
	"yaml":        "  NAME: <VALUE>",
	"ini":         "NAME = <VALUE>",
	"quoted":      `NAME = "<VALUE>"`,
	"json":        `{"NAME": "<VALUE>", "id": 1}`,
	"python dict": `cfg = {'NAME': '<VALUE>'}`,
	"go":          `NAME := "<VALUE>"`,
	"ruby":        `'NAME' => '<VALUE>',`,
	"pydantic":    `NAME: str = "<VALUE>"`,
	"typed go":    `var NAME string = "<VALUE>"`,
	"rust":        `const NAME: &str = "<VALUE>";`,
}

var placeholder = regexp.MustCompile(`\{(\w+):(\d+)\}`)

func expand(
	t *testing.T, shape string, rng *rand.Rand, sample int,
) string {
	t.Helper()
	secretEnd := strings.LastIndex(shape, ">")
	return placeholder.ReplaceAllStringFunc(shape, func(p string) string {
		parts := placeholder.FindStringSubmatch(p)
		alphabet := alphabets[parts[1]]
		length, err := strconv.Atoi(parts[2])
		require.NoError(t, err)

		value := make([]byte, length)
		for i := range value {
			value[i] = alphabet[rng.IntN(len(alphabet))]
		}
		if strings.Index(shape, p)+len(p) == secretEnd {
			last := len(alphabet) - 1 - sample%len(alphabet)
			value[length-1] = alphabet[last]
		}
		return string(value)
	})
}

func assertReports(t *testing.T, ruleID, shape string) {
	t.Helper()
	rule, ok := builtinDetector().registry.Get(ruleID)
	require.True(t, ok)

	rng := rand.New(rand.NewPCG(1, 2))
	for sample := range samplesPerShape {
		line := expand(t, shape, rng, sample)
		before, rest, _ := strings.Cut(line, "<")
		secret, after, _ := strings.Cut(rest, ">")
		line = before + secret + after

		if rule.Entropy != nil &&
			rules.ShannonEntropy(secret) < minEntropy(rule, secret) {
			continue
		}
		require.Equal(t, secret, detect(line)[ruleID], line)
	}
}

var builtinDetector = sync.OnceValue(func() *Detector {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	return NewDetector(reg)
})

func detect(line string) map[string]string {
	found := make(map[string]string)
	for _, f := range builtinDetector().Detect(types.Chunk{
		Content: line, FilePath: "app.txt", LineStart: 1,
	}) {
		found[f.RuleID] = f.Secret
	}
	return found
}

func TestEveryBuiltinRuleReportsWhatItsProviderIssues(t *testing.T) {
	t.Parallel()

	for _, rule := range builtinDetector().registry.All() {
		_, isToken := tokenShapes[rule.ID]
		_, isAssigned := assignedShapes[rule.ID]
		assert.True(t, isToken || isAssigned, "no shape for %s", rule.ID)
	}

	for ruleID, shapes := range tokenShapes {
		for _, shape := range shapes {
			t.Run(ruleID+" "+shape, func(t *testing.T) {
				t.Parallel()
				assertReports(t, ruleID, shape)
			})
		}
	}
}

func TestProviderKeysAreFoundInEveryKindOfAssignment(t *testing.T) {
	t.Parallel()

	for ruleID, shapesByName := range assignedShapes {
		for name, shapes := range shapesByName {
			for _, format := range slices.Sorted(maps.Keys(assignments)) {
				for _, shape := range shapes {
					line := strings.NewReplacer(
						"NAME", name, "VALUE", shape,
					).Replace(assignments[format])

					t.Run(ruleID+" "+line, func(t *testing.T) {
						t.Parallel()
						assertReports(t, ruleID, line)
					})
				}
			}
		}
	}
}

func TestGenericRulesReadCommonFileFormats(t *testing.T) {
	t.Parallel()

	const value = "xK9mP2vL5nQ8jR3t"

	for line, ruleID := range map[string]string{
		`export DB_PASSWORD=` + value:                 "generic-password",
		`      - POSTGRES_PASSWORD=` + value:          "generic-password",
		`Environment="DB_PASSWORD=` + value + `"`:     "generic-password",
		`password: ` + value + ` # rotate me`:         "generic-password",
		`spring.datasource.password=` + value:         "generic-password",
		`app.config['DB_PASSWORD'] = '` + value + `'`: "generic-password",
		`:password => "` + value + `",`:               "generic-password",
		`client-secret: ` + value:                     "generic-secret",
		`secret-key: ` + value:                        "generic-secret",
		`app.config["SECRET_KEY"] = "` + value + `"`:  "generic-secret",
		`x-api-key: ` + value:                         "generic-api-key",
		`API_SECRET=` + value:                         "generic-api-key",
		`"accessToken": "` + value + `"`:              "generic-token",
		`-H "Authorization: Bearer ` + value + `"`:    "generic-token",
		`Authorization: Bearer ` + value:              "generic-token",
	} {
		assert.Equal(t, value, detect(line)[ruleID], line)
	}

	for _, password := range []string{
		"correct horse battery staple", "SuperSecret!Pass",
	} {
		line := `password = "` + password + `"`
		assert.Equal(t, password, detect(line)["generic-password"])
	}
	assert.Equal(t, "SuperSecret123",
		detect(`MYSQL_ROOT_PASSWORD=SuperSecret123`)["generic-password"])
}

func TestGenericRulesReadTypedDeclarations(t *testing.T) {
	t.Parallel()

	const value = "Sup3rS3cret!2024"

	for _, declaration := range []string{
		`POSTGRES_PASSWORD: str = "VALUE"`,
		`password: Optional[str] = "VALUE"`,
		`password: str | None = 'VALUE'`,
		`DB_PASSWORD: Final = "VALUE"`,
		`def connect(user: str, password: str = "VALUE"):`,
		`const password: string = "VALUE";`,
		`private password: string | undefined = 'VALUE';`,
		`private const val DB_PASSWORD: String = "VALUE"`,
		`var password: String? = "VALUE"`,
		`const PASSWORD: &'static str = "VALUE";`,
		`const password: []const u8 = "VALUE";`,
		`const DefaultPassword string = "VALUE"`,
		`Password : constant String := "VALUE";`,
		`Private Const PASSWORD As String = "VALUE"`,
		`static const char password[] = "VALUE";`,
		`char password[32] = "VALUE";`,
	} {
		line := strings.Replace(declaration, "VALUE", value, 1)
		assert.Equal(t, value, detect(line)["generic-password"], line)
	}

	for _, line := range []string{
		`<token type="KeywordDeclaration"/>`,
		`<input type=password class="form-input w-full">`,
		`const AuthTypePassword AuthType = "password-authentication"`,
		`case .password: title = "Enter your passphrase"`,
		`if password: message = "The passphrase is set"`,
		`def login(password: str, realm: str = "customers-europe"):`,
		`token_type: str = "bearer-of-good-news"`,
		`<p><b>Password: </b>A string <a href="77dbfdbb-6627-4871">`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestPasswordsMayContainQuotes(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]string{
		`password = "it's-S3cret-2024"`:         `it's-S3cret-2024`,
		`password = 'Kx92mQpL"aZp71mQ'`:         `Kx92mQpL"aZp71mQ`,
		`password = "Kx92mQpL\"aZp71mQ"`:        `Kx92mQpL\"aZp71mQ`,
		`password = 'C:\Kx92mQpL\'`:             `C:\Kx92mQpL\`,
		`{"password": "Kx92mQpL'aZp71mQ"}`:      `Kx92mQpL'aZp71mQ`,
		`{"password": "Kx92mQpL\"aZp71mQ"}`:     `Kx92mQpL\"aZp71mQ`,
		`{'password': 'Kx92mQpL"aZp71mQ'}`:      `Kx92mQpL"aZp71mQ`,
		`DB_PASSWORD=Kx92mQpL'aZp71mQ`:          `Kx92mQpL'aZp71mQ`,
		`Environment='DB_PASSWORD=Kx92mQpLaZ'`:  `Kx92mQpLaZ`,
		`password = "Kx92mQpL", user = "bob"`:   `Kx92mQpL`,
		`{'password': 'Kx92mQpL', 'user': 'b'}`: `Kx92mQpL`,

		`password: 'Kx92-mQpL-aZ''s'`:           `Kx92-mQpL-aZ''s`,
		`'password': 'Kx92''mQpL''aZp71mQ'`:     `Kx92''mQpL''aZp71mQ`,
		`password = "Kx92-mQpL-aZ""s"`:          `Kx92-mQpL-aZ""s`,
		`{"password":"Kx92mQpL","user":""}`:     `Kx92mQpL`,
		`{"user":"","password":"Kx92mQpL"}`:     `Kx92mQpL`,
		`{'user':'','password':'Kx92mQpL-aZ'};`: `Kx92mQpL-aZ`,
	} {
		assert.Equal(t, want, detect(line)["generic-password"], line)
	}

	assert.Equal(t, `Kx92mQpL'aZp71mQ`, detect(
		`"Server=tcp:a.database.windows.net;Password=Kx92mQpL'aZp71mQ;"`,
	)["azure-connection-string"])
}

func TestQuotedPasswordsAreReportedWhole(t *testing.T) {
	t.Parallel()

	const samples = 1000
	var printable []byte
	for c := byte('!'); c <= '~'; c++ {
		printable = append(printable, c)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range samples {
		password := make([]byte, 16+rng.IntN(16))
		for i := range password {
			password[i] = printable[rng.IntN(len(printable))]
		}
		password[rng.IntN(len(password))] = '7'
		for _, format := range []string{
			`password = "VALUE"`, `password = 'VALUE'`,
			`{"password": "VALUE", "id": 1}`, `{'password': 'VALUE', 'id': 1}`,
		} {
			before, after, _ := strings.Cut(format, "VALUE")
			quote := after[:1]
			escaped := strings.NewReplacer(`\`, `\\`, quote, `\`+quote).
				Replace(string(password))
			line := before + escaped + after
			require.Equal(t, escaped, detect(line)["generic-password"], line)
		}
	}
}

func TestGenericRulesIgnoreCodeAndLabels(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`password = getPasswordFromVault(user)`,
		`password = os.environ["DB_PASSWORD_1"]`,
		`password: Optional[str] = None`,
		`self.password = hashed_password`,
		`token = generate_token_v2(user)`,
		`const password = formData.get('password') as string`,
		`{ password: this.state.password1 }`,
		`NL80211_ATTR_SAE_PASSWORD = C.NL80211_ATTR_SAE_PASSWORD`,
		`"NVD_API_KEY": "collectors.cve.nvd_api_key",`,
		`aria-label={show ? 'Hide password' : 'Show password'}`,

		`password=$DB_PASS1`,
		`password=${DB_PASS1}`,
		`password: *default_password_1`,
		`POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?POSTGRES_PASSWORD required}`,

		`PWD=/home/user1/src/project2`,
		`secret: /run/secrets/db_password1`,
		`token: https://auth.acme.io/oauth2/token`,

		`"password": "Mot de passe oublié"`,
		`"confirmPassword": "Repetir contraseña"`,
		`"password": "Slaptažodis"`,
		`"newPassword": "新しいパスワード"`,
		`"token": "Repository Access Token (Can access 1 repository)"`,
		`Bearer authentication-scheme`,

		`'password' => 'required|string|min:8|confirmed',`,
		`password: "min:8|confirmed"`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestConnectionTemplatesAreNotSecrets(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`fmt.Sprintf("postgres://%s:%s@%s:%d/app", user, pw, host, port)`,
		`fmt.Sprintf("%s:%s@tcp(%s)/app?parseTime=true", user, pw, addr)`,
		`url = "redis://:$REDIS_PASSWORD@cache:6379/0"`,
		`url = "mysql://app:$(DB_PASSWORD)@db/app"`,
		`url = "mongodb://app:<password>@c0.mongodb.net/app"`,
		`url = "postgres://app:********@db/app"`,
		`git clone https://bob:$GIT_PASSWORD_1@git.acme.io/app.git`,
		`git clone https://bob:${GIT_PASSWORD_1}@git.acme.io/app.git`,
		`git clone "https://bob:{{ git_password_1 }}@git.acme.io/app.git"`,
		`url = "https://bob:<your-password-1>@git.acme.io/app.git"`,
		`https://fonts.acme.io/css?family=Inter:wght@400;500;600;700`,
		`Server=tcp:a.database.windows.net;User ID=b;Password={your_password};`,
		`Server=tcp:{0}.database.windows.net;User ID={1};Password={2};`,
		`f"Server=tcp:{host}.database.windows.net;Pwd={self.get_password(1)};"`,
		`"Server=tcp:%s.database.windows.net;Uid=%s;Pwd={%s};"`,
		`"Server=tcp:$server.database.windows.net;Pwd={$password};"`,
		`"Server=tcp:a.database.windows.net;Pwd={" + password + "};"`,
		`'Server=tcp:a.database.windows.net;Pwd={'+password+'};'`,
		`password: "<%= @db_password %>"`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestPasswordsInBracesAreReportedWhole(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		"xK9mP2vL5nQ8jR3t", "xK9m;P2vL!5nQ8", "Winter;Rain!",
		"xK9m}}P2v;L5nQ8jR3t", "it's;S3cret-2024",
	} {
		line := "Driver={ODBC Driver 18 for SQL Server};" +
			"Server=tcp:acme.database.windows.net,1433;Uid=sa;" +
			"Pwd={" + password + "};Encrypt=yes;"
		assert.Equal(t,
			"{"+password+"}", detect(line)["azure-connection-string"], line)
	}

	assert.Equal(t, "{xK9m}P2vL5nQ8", detect(
		`Server=tcp:a.database.windows.net;Password={xK9m}P2vL5nQ8;`,
	)["azure-connection-string"])
	assert.Equal(t, "{3f2504e0-4f89-11d3-9a0c-0305e82c3301}", detect(
		`client_secret = "{3f2504e0-4f89-11d3-9a0c-0305e82c3301}"`,
	)["generic-secret"])
}

func TestPrivateKeyOnOneLineIsReportedWhole(t *testing.T) {
	t.Parallel()

	const body = `\nMHcCAQEEIIGlRFCzR3Qb6Yz0N5x2sYw3k7Lq9PZf\nAwEHoUQDQgAE==\n`
	key := `-----BEGIN PRIVATE KEY-----` + body

	found := detect(
		`"private_key": "` + key + `-----END PRIVATE KEY-----\n",`,
	)
	assert.Equal(t, map[string]string{"private-key-pkcs8": key}, found)

	assert.Equal(t,
		map[string]string{"private-key-pkcs8": key[:27]},
		detect(`if strings.HasPrefix(s, "`+key[:27]+`") {`))
}

func TestFixedFormatTokensMayContainDictionaryWords(t *testing.T) {
	t.Parallel()

	for ruleID, urls := range map[string][]string{
		"postgres-connection": {
			"postgresql://app:s3cRetP4ss@db.acme.io:5432/test",
			"postgresql://postgres:s3cRetP4ss@db.abcdefg.supabase.co/postgres",
		},
		"mysql-connection": {
			"mysql://app:s3cRetP4ss@a.cluster-c1.us-east-1.rds.amazonaws.com/x",
		},
		"redis-connection": {
			"redis://default:s3cRetP4ss@redis-cache.internal:6379/0",
		},
	} {
		for _, url := range urls {
			assert.Equal(t, url, detect(url)[ruleID])
		}
	}
}

func TestDictionaryDropsIdentifiersAndPathsOnly(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		"Kx92-node-Zp71mQ",
		"Admin-9xKq!72vTz",
		"Backup-Server-2024!",
		"admin_account#1",
		"Winter.2024",
		"john.smith1980",
		"Tiger.Falcon99",
		"Monkey.Banana99",
	} {
		for _, before := range []string{`password = "`, `"password": "`} {
			line := before + password + `"`
			assert.Equal(t, password, detect(line)["generic-password"], line)
		}
		line := "DB_PASSWORD=" + password
		assert.Equal(t, password, detect(line)["generic-password"], line)
	}
	assert.Equal(t, "tiger.falcon.river",
		detect(`password = "tiger.falcon.river"`)["generic-password"])

	const token = "acme_service_Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf"
	assert.Equal(t,
		token, detect(`x = "` + token + `"`)[rules.EntropyRule.ID])

	for _, line := range []string{
		`token = "module_controller_factory"`,
		`secret = "kubernetes-dashboard-csrf"`,
		`password = "admin_cache_key_value"`,
		`token = "x509_certificate_chain"`,
		`secret = "oauth2-client-credentials"`,
		`url = "https://acme.io/channel/UCxzC4EngIsMrPmbm6Nxvb-A"`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestEntropyScanLeavesTheVariableNameOut(t *testing.T) {
	t.Parallel()

	const (
		short  = "xK9mP2vL5nQ8jR3t"
		long   = "Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S"
		padded = "Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0Sq7=="
	)

	for line, want := range map[string]string{
		"MASTER_KEY=" + long:           long,
		"SESSION_KEY=" + long:          long,
		"DEFAULT_ENCRYPTION=" + padded: padded,
		"MASTER_KEY=" + short:          short,
		`{"kid": "` + long + `"}`:      long,
	} {
		assert.Equal(t, want, detect(line)[rules.EntropyRule.ID], line)
	}

	for _, line := range []string{
		"WORKSPACE_NAME=quick-brown-fox",
		"SESSION_BACKEND=django-redis-sentinel",
		"pool_maxsize=DEFAULT_POOLSIZE",
		"SOME_VERY_LONG_NAME=production_value",
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestOnlyTheEntropyScanLeavesMinifiedFilesOut(t *testing.T) {
	t.Parallel()

	const line = `a={password:"xK9mP2vL5nQ8jR3t"},` +
		`b={id:"Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S"}`
	for path, want := range map[string][]string{
		"static/app.js":         {"generic-password", rules.EntropyRule.ID},
		"static/app.min.js":     {"generic-password"},
		"static/app.min.css":    {"generic-password"},
		"static/app.min.js.map": {"generic-password"},
		"static/admin.js":       {"generic-password", rules.EntropyRule.ID},
	} {
		var got []string
		for _, f := range builtinDetector().Detect(types.Chunk{
			Content: line, FilePath: path, LineStart: 1,
		}) {
			got = append(got, f.RuleID)
		}
		assert.Equal(t, want, got, path)
	}
}

func TestEverydayPasswordsAreFound(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		"Summer2024", "p@ssw04d", "Tr0ub4dor", "b@seball4", "letmein22",
		"Passw1rd", "Гора2024", "Password1", "passw0rd", "passwd123",
		"mypass12", "MyPasswd1", "secret123", "aabbcd12",
	} {
		require.Less(t, rules.ShannonEntropy(password), 3.0, password)
		for line, ruleID := range map[string]string{
			`password = "` + password + `"`:                      "generic-password",
			`"password": "` + password + `",`:                    "generic-password",
			`DB_PASSWORD=` + password:                            "generic-password",
			`Server=db;User Id=sa;Password=` + password + `;`:    "generic-password",
			`https://bob:` + password + `@git.acme.io/app.git`:   "url-password",
			`curl -u 'bob:` + password + `' https://acme.io/api`: "command-password",
		} {
			assert.Equal(t, password, detect(line)[ruleID], line)
		}
	}
}

func TestWhatIsTooSimpleForAPasswordIsLeftOut(t *testing.T) {
	t.Parallel()

	for name, line := range map[string]string{
		"a label":                 `password: "Password"`,
		"a label in German":       `password: "Passwort"`,
		"fewer than 8 characters": `DB_PASSWORD=hunter2`,
		"7 characters, 11 bytes":  `DB_PASSWORD=Гора123`,
		"digits alone":            `password = "34051570"`,
		"too few characters":      `password = "aaaa1111"`,
		"one character too few":   `password = "aaabcd12"`,
	} {
		assert.Empty(t, detect(line), name)
	}
}

func TestTheNameOfAFieldIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"password1", "password2", "p4passwd", "passwd_1", "db_pass1", "newpass2",
		"dbPasswd1", "old_pwd2", "passphrase1",
	} {
		require.Less(t, rules.ShannonEntropy(name), 3.0, name)
		require.GreaterOrEqual(t, rules.ShannonEntropy(name), 2.5, name)
		for _, line := range []string{
			"password = " + name, "self.password = " + name,
			`"password": ` + name + ",", "password: " + name,
			`password2: "` + name + `",`, `setPassword("` + name + `")`,
			`@sensitive_variables("password", "` + name + `")`,
			"mysql -u root -p" + name + " app",
		} {
			assert.Empty(t, detect(line), line)
		}
	}
}

func TestSymbolsCountTowardsPasswordEntropy(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		"k#9$L!2@x^7&",
		"Summer#2024!",
		"P@ssw0rd!2024",
		"верблюд7Гора",
	} {
		line := `password = "` + password + `"`
		assert.Equal(t, password, detect(line)["generic-password"])
	}

	for _, line := range []string{
		`password = "!!!!!!!!!!!!"`,
		`password = "abcabcabcabc"`,
	} {
		assert.Empty(t, detect(line), line)
	}
}
