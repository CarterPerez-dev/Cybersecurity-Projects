/*
©AngelaMos | 2026
secret_examples_test.go

Tests: one made-up secret for every form a pattern is there for

The forms come from the providers, not from the patterns: the prefix, the
length, and the characters of what they hand out, and the variable it usually
is in. An option or a YAML key spells that name with hyphens, or without a
separator. Every secret is put together at run time from a few repeated
characters. The source has no token in it, so no scanner reports this file.

Tests:
  TestSecretPatterns_FindTheirSecrets - every pattern has an example, and
finds it in every spelling of its variable
  TestDetectSecrets_PublicValues - identifiers, and keys that providers call
public
  TestDetectSecrets_GoogleKeysLookAlike - the public one of a Firebase app is
reported like any other
  TestDetectSecrets_GoogleAuthorizationKeys - the newer ones for Gemini

Connects to:
  secrets.go - SecretPatterns under test
  secrets_test.go - detected, and the rules for text around a secret
*/

package rules

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

var assignedName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*=`)

func repeated(characters string, length int) string {
	return strings.Repeat(characters, length/len(characters)+1)[:length]
}

func digits(length int) string {
	return repeated("1234567890", length)
}

func hex(length int) string {
	return repeated("0a1b2c3d4e5f", length)
}

func upper(length int) string {
	return repeated("A1B2C3D4", length)
}

func mixed(length int) string {
	return repeated("aB3xK9mP", length)
}

func jsonWebToken(payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		encode([]byte(payload)) + "." + mixed(43)
}

func withPrefixes(rest string, prefixes ...string) []string {
	var tokens []string
	for _, prefix := range prefixes {
		tokens = append(tokens, prefix+rest)
	}
	return tokens
}

func privateKey(kind string) string {
	return "-----BEGIN " + kind + "-----"
}

func spellings(assignment string) []string {
	name := assignedName.FindString(assignment)
	value := assignment[len(name):]
	return []string{
		assignment,
		strings.ReplaceAll(name, "_", "-") + value,
		strings.ReplaceAll(name, "_", "") + value,
	}
}

func secretExamples() map[string][]string {
	const (
		slackHooks = "https://hooks.slack.com/"
		invoke     = "/triggers/manual/paths/invoke?api-version=1&sig="
		supabase   = `{"iss":"supabase","ref":"abcdefghijklmnopqrst",` +
			`"role":"service_role","iat":1700000000}`
	)

	return map[string][]string{
		"AWS Access Key ID": withPrefixes(
			upper(16), "AKIA", "ABIA", "ACCA", "ASIA",
		),
		"AWS Secret Access Key": {"AWS_SECRET_ACCESS_KEY=" + mixed(40)},
		"AWS Session Token":     {"AWS_SESSION_TOKEN=" + mixed(356)},

		"GCP Service Account JSON": {
			`{"type": "service_account", "project_id": "shop"}`,
		},
		"Google API Key":             {"AIza" + mixed(35)},
		"Google Authorization Key":   {"AQ.Ab" + mixed(48)},
		"Google OAuth Client Secret": {"GOCSPX-" + mixed(28)},

		"Azure Storage Account Key": {
			"DefaultEndpointsProtocol=https;AccountName=shop;AccountKey=" +
				mixed(86) + "==;EndpointSuffix=core.windows.net",
		},
		"Azure Key": {
			"AZURE_STORAGE_KEY=" + mixed(86) + "==",
			"AZURE_KEY=" + mixed(86) + "==",
		},
		"Azure Application Secret": {
			mixed(3) + "8Q~" + mixed(34), uuid + "." + mixed(34),
		},

		"GitHub Personal Access Token": append(
			withPrefixes(mixed(36), "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
			"https://github_pat_"+mixed(22)+"_"+mixed(59)+"@github.com/a/b",
			"ghs_123456_"+jsonWebToken(`{"iss":"1"}`),
		),
		"GitHub Token": {"GITHUB_TOKEN=" + hex(40)},

		"GitLab Personal Access Token": {
			"glpat-" + mixed(20), "glpat-" + mixed(27) + ".01" + mixed(7),
		},
		"GitLab Runner Token": withPrefixes(mixed(20), "glrt-", "glrtr-"),
		"GitLab Deploy, Job, or Service Token": withPrefixes(
			mixed(20),
			"gldt-", "glcbt-64_", "gljsrt-", "glptt-", "glft-", "glimt-",
			"glagent-", "glwt-", "gloas-", "glsoat-", "glffct-", "glhcat-",
		),

		"Slack Token": withPrefixes(
			digits(12)+"-"+digits(12)+"-"+mixed(24),
			"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
		),
		"Slack Webhook URL": {
			slackHooks + "services/T" + upper(8) + "/B" + upper(8) + "/" +
				mixed(24),
			slackHooks + "workflows/T" + upper(10) + "/A" + upper(10) + "/" +
				digits(18) + "/" + mixed(24),
			slackHooks + "triggers/E" + upper(10) + "/" + digits(13) + "/" +
				hex(32),
		},
		"Slack Rotating or App-Level Token": {
			"xoxe.xoxb-1-" + mixed(160),
			"xoxe-1-" + mixed(146),
			"xapp-1-A" + upper(10) + "-" + digits(13) + "-" + hex(64),
		},

		"Stripe API Key": withPrefixes(
			mixed(24), "sk_live_", "sk_test_", "rk_live_", "sk_org_live_",
		),
		"Stripe Webhook Secret": {"whsec_" + mixed(32)},

		"Twilio Auth Token or API Key": withPrefixes(
			hex(32), "TWILIO_AUTH_TOKEN=", "TWILIO_API_KEY=",
		),
		"Twilio API Key": {"SK" + hex(32)},

		"SendGrid API Key": {"SG." + mixed(22) + "." + mixed(43)},
		"Mailgun API Key": {
			"key-" + hex(32), hex(32) + "-" + hex(8) + "-" + hex(8),
		},

		"NPM Access Token": {"npm_" + mixed(36)},
		"NPM Auth Token in .npmrc": {
			"//registry.npmjs.org/:_authToken=" + uuid,
		},
		"PyPI API Token": {"pypi-AgEIcHlwaS5vcmc" + mixed(150)},
		"Docker Hub Access Token": {
			"dckr_pat_" + mixed(27), "dckr_oat_" + mixed(32),
		},

		"SSH Private Key": {
			privateKey("RSA PRIVATE KEY"), privateKey("DSA PRIVATE KEY"),
			privateKey("EC PRIVATE KEY"), privateKey("OPENSSH PRIVATE KEY"),
		},
		"Generic Private Key":   {privateKey("PRIVATE KEY")},
		"PGP Private Key":       {privateKey("PGP PRIVATE KEY BLOCK")},
		"Encrypted Private Key": {privateKey("ENCRYPTED PRIVATE KEY")},

		"JSON Web Token":            {jsonWebToken(`{"sub":"app"}`)},
		"HTTP Basic Authentication": {"Authorization: Basic " + mixed(24)},
		"Bearer Token": {
			"Authorization: Bearer " + mixed(40),
			"authorization: bearer " + jsonWebToken(`{"sub":"app"}`),
		},

		"Database Connection URL with credentials": {
			"postgres://app:hunter2@db/app",
		},
		"Connection String with password": {
			"Server=db;Database=app;Password=hunter2;",
			"Data Source=db;User Id=app;Pwd=hunter2",
		},
		"MongoDB Atlas Connection String": {
			"mongodb+srv://app:hunter2@shop.abcde.mongodb.net/app",
		},

		"Datadog API Key":         {"DD_API_KEY=" + hex(32)},
		"Datadog Application Key": {"DD_APP_KEY=" + hex(40)},

		"PagerDuty API Token": {"pd_" + mixed(20) + "_" + mixed(7)},
		"PagerDuty API Key":   {"PAGERDUTY_API_KEY=u+" + mixed(18)},

		"Heroku API Key": {
			"HEROKU_API_KEY=" + uuid, "HRKU-" + uuid, "HRKU-AA" + mixed(58),
		},
		"DigitalOcean Access Token": withPrefixes(
			hex(64), "dop_v1_", "doo_v1_", "dor_v1_",
		),
		"DigitalOcean Token": {"DIGITALOCEAN_TOKEN=" + hex(64)},
		"Linode API Token":   {"LINODE_TOKEN=" + hex(64)},
		"Vultr API Key":      {"VULTR_API_KEY=" + upper(36)},

		"Oracle Cloud Infrastructure API Key": {"OCI_API_KEY=" + mixed(344)},
		"IBM Cloud API Key": {
			"IBM_CLOUD_API_KEY=" + mixed(44),
		},
		"Alibaba Cloud Access Key ID": {"LTAI5t" + mixed(18)},
		"Alibaba Cloud Access Key Secret": withPrefixes(
			mixed(30),
			"ALIBABA_CLOUD_ACCESS_KEY_SECRET=", "ALIBABA_ACCESS_KEY_SECRET=",
		),

		"CircleCI API Token": {
			"CIRCLE_TOKEN=" + hex(40),
			"CCIPAT_" + mixed(22) + "_" + hex(40),
			"CCIPRJ_" + mixed(22) + "_" + hex(40),
		},
		"Travis CI API Token": {"TRAVIS_TOKEN=" + mixed(22)},
		"Buildkite API Token": {
			"BUILDKITE_TOKEN=" + hex(40), "bkua_" + hex(40),
		},
		"Drone CI Token": {"DRONE_TOKEN=" + mixed(32)},
		"TeamCity Access Token": {
			"TEAMCITY_TOKEN=" + jsonWebToken(`{"sub":"app"}`),
		},
		"Bamboo API Token": {"BAMBOO_API_TOKEN=" + mixed(44)},

		"Discord Webhook URL": {
			"https://discord.com/api/webhooks/" + digits(19) + "/" +
				mixed(68),
		},
		"Discord App Webhook URL": {
			"https://discordapp.com/api/webhooks/" + digits(18) + "/" +
				mixed(68),
		},
		"Discord Bot Token": {
			"M" + mixed(23) + "." + mixed(6) + "." + mixed(27),
			"M" + mixed(25) + "." + mixed(6) + "." + mixed(38),
			"N" + mixed(23) + "." + mixed(6) + "." + mixed(38),
			"O" + mixed(23) + "." + mixed(6) + "." + mixed(38),
		},
		"Telegram Bot Token": {digits(10) + ":AA" + mixed(33)},
		"Microsoft Teams Webhook URL": {
			"https://shop.webhook.office.com/webhookb2/" + uuid + "@" +
				uuid + "/IncomingWebhook/" + hex(32) + "/" + uuid,
			"https://prod-12.westeurope.logic.azure.com:443/workflows/" +
				hex(32) + invoke + mixed(43),
			"https://default1.environment.api.powerplatform.com:443/" +
				"powerautomate/automations/direct/workflows/" + hex(32) +
				invoke + mixed(43),
		},

		"PayPal Client Secret": {"PAYPAL_CLIENT_SECRET=" + mixed(80)},
		"PayPal Access Token":  {"PAYPAL_ACCESS_TOKEN=A21AA" + mixed(90)},
		"Square Access Token": {
			"sq0atp-" + mixed(22), "sandbox-sq0atb-" + mixed(22),
			"sq0csp-" + mixed(43), "sandbox-sq0csb-" + mixed(43),
		},
		"Square OAuth Secret": {"EAAA" + mixed(60)},
		"Braintree Access Token": withPrefixes(
			hex(32), "BRAINTREE_PRIVATE_KEY=", "BRAINTREE_ACCESS_TOKEN=",
		),
		"Authorize.net Transaction Key": {
			"AUTHORIZENET_TRANSACTION_KEY=" + mixed(16),
			"AUTHORIZE_NET_TRANSACTION_KEY=" + mixed(16),
		},

		"Postmark Token": withPrefixes(
			uuid, "POSTMARK_API_TOKEN=", "POSTMARK_SERVER_TOKEN=",
		),
		"SparkPost API Key":        {"SPARKPOST_API_KEY=" + hex(40)},
		"Amazon SES SMTP Password": {"SES_SMTP_PASSWORD=" + mixed(44)},

		"New Relic User API Key":    {"NRAK-" + upper(27)},
		"New Relic Browser API Key": {"NRJS-" + hex(19)},
		"New Relic License Key": {
			"NEW_RELIC_LICENSE_KEY=" + hex(40), hex(32) + "FFFFNRAL",
		},
		"Splunk Authentication Token": {"SPLUNK_TOKEN=" + uuid},
		"Splunk HEC Token":            {"Authorization: Splunk " + uuid},
		"Sumo Logic Access ID/Key": {
			"SUMOLOGIC_ACCESS_ID=su" + mixed(12),
			"SUMO_LOGIC_ACCESS_KEY=" + mixed(64),
		},
		"Elastic API Key":        {"ELASTIC_API_KEY=" + mixed(60)},
		"Elasticsearch Password": {"ELASTICSEARCH_PASSWORD=" + mixed(20)},
		"Grafana Cloud API Key":  {"GRAFANA_API_KEY=eyJrIjoi" + mixed(76)},
		"Grafana Service Account Token": {
			"glsa_" + mixed(32) + "_" + hex(8),
		},
		"Grafana Cloud API Token": {"glc_eyJ" + mixed(60) + "=="},

		"CockroachDB Connection String": {
			"postgresql://app:hunter2@shop-1234.g95.cockroachlabs.cloud:" +
				"26257/app",
		},
		"PlanetScale Token": withPrefixes(
			mixed(43), "pscale_tkn_", "pscale_oauth_",
		),
		"PlanetScale Password":      {"pscale_pw_" + mixed(43)},
		"Supabase Service Role Key": {jsonWebToken(supabase)},
		"Supabase Secret Key or Access Token": {
			"sb_secret_" + mixed(22) + "_" + mixed(8), "sbp_" + hex(40),
		},

		"Auth0 Client Secret": {"AUTH0_CLIENT_SECRET=" + mixed(64)},
		"Auth0 Management API Token": {
			"AUTH0_API_TOKEN=" + jsonWebToken(`{"iss":"auth0"}`),
		},
		"Okta API Token": {"OKTA_API_TOKEN=00" + mixed(40)},
		"Okta API Token (SSWS format)": {
			"Authorization: SSWS 00" + mixed(40),
		},
		"Clerk Secret Key (Test)": {"sk_test_" + mixed(48)},
		"Clerk Secret Key (Live)": {"sk_live_" + mixed(48)},

		"OpenAI API Key (Legacy)": {"sk-" + mixed(48)},
		"OpenAI Project API Key":  {"sk-proj-" + mixed(156)},
		"OpenAI Service Account or Admin API Key": withPrefixes(
			mixed(124), "sk-svcacct-", "sk-admin-",
		),
		"Anthropic API Key": withPrefixes(
			mixed(93)+"AA",
			"sk-ant-api03-", "sk-ant-admin01-", "sk-ant-oat01-",
		),
		"HuggingFace Access Token": {"hf_" + mixed(34)},
		"Replicate API Token":      {"r8_" + mixed(37)},
		"Pinecone API Key": {
			"PINECONE_API_KEY=" + uuid,
			"pcsk_" + mixed(6) + "_" + mixed(63),
		},

		"Algolia Admin API Key":  {"ALGOLIA_ADMIN_API_KEY=" + hex(32)},
		"Algolia API Key Header": {"X-Algolia-API-Key: " + hex(32)},
		"Cloudinary URL with API Secret": {
			"cloudinary://" + digits(15) + ":" + mixed(27) + "@shop",
		},
		"Cloudinary API Secret": {"CLOUDINARY_API_SECRET=" + mixed(27)},
		"Mapbox Secret Token": {
			"sk.eyJ1Ijoi" + mixed(60) + "." + mixed(22),
		},
		"Plaid API Secret": {"PLAID_SECRET=" + hex(30)},
		"Plaid Access Token": withPrefixes(
			uuid,
			"access-sandbox-", "access-development-", "access-production-",
		),

		"Bitbucket App Password": {
			"BITBUCKET_APP_PASSWORD=" + mixed(20),
			"https://me:ATBB" + mixed(32) + "@bitbucket.org/a/b",
		},
		"Atlassian API Token": {
			"ATLASSIAN_TOKEN=" + mixed(24),
			"ATATT3" + mixed(185) + "=",
			"ATCTT3" + mixed(170) + "=" + hex(8),
		},
		"Confluent Cloud API Secret": {"cflt" + mixed(60)},

		"Redis Connection String with Password": {
			"redis://:hunter2@redis:6379",
		},
		"Redis SSL Connection String": {"rediss://app:hunter2@redis:6380"},

		"Cloudflare Global API Key": {
			"CLOUDFLARE_API_KEY=" + hex(37), "cfk_" + mixed(48),
		},
		"Cloudflare API Token": {
			"CLOUDFLARE_API_TOKEN=" + mixed(40),
			"cfut_" + mixed(48), "cfat_" + mixed(48), "cfoat_" + mixed(48),
		},
		"Sentry Auth Token": {
			"SENTRY_AUTH_TOKEN=" + hex(64),
			"sntrys_eyJ" + mixed(120) + "_" + mixed(43),
			"sntryu_" + hex(64),
		},

		"API Key": {
			"api_key: " + mixed(32), "APIKEY=" + mixed(32),
			"api-secret=" + mixed(32), `"apisecret": "` + mixed(32) + `"`,
		},
		"Password": {"password=hunter2-prod"},
	}
}

func TestSecretPatterns_FindTheirSecrets(t *testing.T) {
	examples := secretExamples()
	for _, pattern := range SecretPatterns {
		assert.NotEmpty(t, examples[pattern.Description], pattern.Description)
	}

	for description, lines := range examples {
		for _, line := range lines {
			for _, text := range spellings(line) {
				assert.Contains(t, detected(text), description, text)

				text = "RUN login " + text + " -y"
				assert.Contains(t, detected(text), description, text)
			}
		}
	}
}

func TestDetectSecrets_PublicValues(t *testing.T) {
	for _, line := range []string{
		"STRIPE_PUBLISHABLE_KEY=pk_live_" + mixed(24),
		"SENTRY_DSN=https://" + hex(32) + "@o1.ingest.us.sentry.io/2",
		"MAPBOX_TOKEN=pk.eyJ1Ijoi" + mixed(60) + "." + mixed(22),
		"SUPABASE_PUBLISHABLE_KEY=sb_publishable_" + mixed(22),
		"GOOGLE_CLIENT_ID=" + digits(12) + "-" + mixed(32) +
			".apps.googleusercontent.com",
		"PLAID_CLIENT_ID=" + hex(24),
		"SQUARE_APPLICATION_ID=sq0idp-" + mixed(22),
		"SQUARE_APPLICATION_ID=sandbox-sq0idb-" + mixed(22),
		"CONFLUENT_CLOUD_API_KEY=" + upper(16),
		"AZURE_TENANT_ID=" + uuid + " AZURE_SUBSCRIPTION_ID=" + uuid,
		`LABEL description="Checks bearer tokens for other services"`,
		"LABEL maintainer=ops@voltaireconsultinggroup.example",
	} {
		assert.Empty(t, detected(line), line)
	}
}

func TestDetectSecrets_GoogleKeysLookAlike(t *testing.T) {
	for _, name := range []string{"FIREBASE", "GEMINI", "MAPS"} {
		line := name + "_API_KEY=AIza" + mixed(35)
		want := []string{"Google API Key", "API Key"}
		assert.Equal(t, want, detected(line), line)
	}
}

func TestDetectSecrets_GoogleAuthorizationKeys(t *testing.T) {
	const name = "Google Authorization Key"
	key := "AQ.Ab" + mixed(48)

	for _, line := range []string{
		"GEMINI_API_KEY=" + key,
		`curl -H "x-goog-api-key: ` + key + `" https://example.com/v1`,
		"curl https://example.com/v1?key=" + key,
	} {
		assert.Contains(t, detected(line), name, line)
	}
	for _, line := range []string{
		"FAQ.About=" + mixed(48),
		"TOKEN=" + mixed(20) + key,
		"AQ.About-this-image",
	} {
		assert.NotContains(t, detected(line), name, line)
	}
}
