/*
©AngelaMos | 2026
secrets_test.go

Tests: which text and which variables count as credentials

A false alarm costs as much as a miss: it fails a build that did what the
tool asks for. Rules are tested in both directions. secret_examples_test.go
has an example for every pattern.

Tests:
  TestDetectSecrets_RoutineText - checksums, UUIDs, user creation, and
passwords that are read from somewhere else
  TestDetectSecrets_Passwords - every way a password follows its keyword
  TestDetectSecrets_NamedTokens - tokens only their variable gives away
  TestDetectSecrets_ProviderTokens - tokens as long as the provider makes
them, and nothing shorter or longer
  TestDetectSecrets_LabeledKeys - keys that also match the generic pattern
  TestDetectSecrets_DatabaseURLs - drivers and TLS variants of a scheme
  TestDetectSecrets_DatabaseURLsWithoutPassword - addresses alone
  TestDetectSecrets_OncePerPattern - several texts, one match per pattern
  TestSecretPatterns_DescriptionsAreUnique - titles are built from them
  TestSensitiveEnvNames - every listed name, and none that its look alone
gives away
  TestIsSensitiveEnvName - names that hold a credential
  TestIsSensitiveEnvName_Suffixes - what may follow the word, and what turns
the name into a setting
  TestIsSensitiveEnvName_Settings - names that describe one, or look like it
  TestIsSensitiveEnvName_Identifiers - what anybody may know
  TestMayBeSecret - switches and file names are not credentials
  TestMayBeSecret_Base64LikeAPath - nine in ten keys that start with a slash
  TestMayBeSecret_Addresses - with and without a password or a token
  TestHoldsCredential - what is left of a value without its variables
  TestHoldsCredential_NestedAddresses - thousands of them take no time
  TestIsHighEntropyString_RandomTokens - four in five, from MinSecretLength on
  TestIsHighEntropyString_Encodings - base64, URL-safe base64, and passwords
  TestIsHighEntropyString_OrdinaryValues - versions, names, paths, checksums

Connects to:
  secrets.go - under test
  config/constants.go - the limits a scan uses
*/

package rules

import (
	"encoding/base64"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/CarterPerez-dev/docksec/internal/config"
)

const (
	commitHash = "7190d9a09daccab2bdd8f48a1681eaf8615054ea"
	sha256Sum  = "c4340cacca000fd7366974e87525ead0" +
		"eb6399bcc0e188794ed9b82f4d34cb78"
	sha512Sum = "0e9a10afa0d2d77607bcc418182cf670" +
		"f7d10395b604a6b70b2f6bd778a809f8" +
		"35b68bdbab62573373834cad8f3d71b2" +
		"c2b054a5009889748a73b8285c577ecc"
	uuid = "123e4567-e89b-12d3-a456-426614174000"
)

func detected(content string) []string {
	var descriptions []string
	for _, pattern := range DetectSecrets(content) {
		descriptions = append(descriptions, pattern.Description)
	}
	return descriptions
}

func TestDetectSecrets_RoutineText(t *testing.T) {
	for _, line := range []string{
		`RUN echo "` + sha512Sum + `  app.tgz" | sha512sum -c -`,
		`RUN echo "` + sha256Sum + `  app.tgz" | sha256sum -c -`,
		"FROM alpine@sha256:" + sha256Sum,
		"RUN git checkout " + commitHash,
		"ENV GPG_KEYS " + strings.ToUpper(commitHash),
		"LABEL build.id=" + uuid,
		"RUN adduser --disabled-password --no-create-home app",
		"RUN adduser --disabled-password --gecos '' app",
		"RUN apt-get install -y passwd ca-certificates",
		`RUN echo "passwd: files systemd" > /etc/nsswitch.conf`,
		`LABEL description="Password protected reverse proxy"`,
		"RUN mysql --password=$MYSQL_ROOT_PASSWORD",
		`RUN mysql --password "$MYSQL_ROOT_PASSWORD"`,
		`RUN PGPASSWORD="$(cat /run/secrets/db_password)" psql`,
		"RUN ./install --password-file /run/secrets/db_password",
		"ENV POSTGRES_PASSWORD_FILE=/run/secrets/db_password",
		"ENV MYSQL_ALLOW_EMPTY_PASSWORD=yes",
		"ENV DB_PASSWORD= PYTHONUNBUFFERED=1",
	} {
		assert.Empty(t, detected(line), line)
	}
}

func TestDetectSecrets_Passwords(t *testing.T) {
	for _, line := range []string{
		"RUN mysql --password=SuperSecret123 -e 'select 1'",
		"RUN mysql --password SuperSecret123 -e 'select 1'",
		"RUN MYPASSWORD='SuperSecret123' ./configure",
		`RUN echo "password: SuperSecret123" > /etc/app.yml`,
		`RUN echo "password = SuperSecret123" > /etc/app.ini`,
		`RUN echo '{"password": "SuperSecret123"}' > /app.json`,
		"RUN echo 'machine git.example.com login ci password " +
			"SuperSecret123' > ~/.netrc",
		`RUN psql -c "CREATE USER app WITH PASSWORD 'SuperSecret123'"`,
		"PASSWORD 'SuperSecret123'",
		"RUN ./backup --passwd SuperSecret123",
		"RUN ./backup --pwd SuperSecret123",
		"RUN echo passwd=SuperSecret123 > /etc/app.ini",
		`RUN echo "pwd: SuperSecret123" > /etc/app.yml`,
	} {
		assert.Equal(t, []string{"Password"}, detected(line), line)
	}
}

func TestDetectSecrets_NamedTokens(t *testing.T) {
	paypalToken := "A" + strings.Repeat("21-aZ_9", 13)

	for _, tc := range []struct{ line, want string }{
		{"X=AKIAIOSFODNN7EXAMPLE ./x", "AWS Access Key ID"},
		{"PAYPAL_ACCESS_TOKEN=" + paypalToken, "PayPal Access Token"},
		{"CIRCLE_TOKEN=" + commitHash, "CircleCI API Token"},
		{"TRAVIS_TOKEN=" + commitHash[:22], "Travis CI API Token"},
		{"POSTMARK_API_TOKEN=" + uuid, "Postmark Token"},
		{"-H 'X-Postmark-Server-Token: " + uuid + "'", "Postmark Token"},
		{"-H 'Authorization: Splunk " + uuid + "'", "Splunk HEC Token"},
	} {
		assert.Equal(t, []string{tc.want}, detected(tc.line), tc.line)
	}
}

func TestDetectSecrets_ProviderTokens(t *testing.T) {
	random := strings.Repeat("aB3x", 12)

	for _, tc := range []struct {
		prefix string
		length int
		suffix string
		want   string
	}{
		{"hf_", 34, "", "HuggingFace Access Token"},
		{"r8_", 37, "", "Replicate API Token"},
		{"glsa_", 32, "_77aee6ac", "Grafana Service Account Token"},
	} {
		for difference, want := range map[int][]string{
			-1: nil, 0: {tc.want}, 1: nil,
		} {
			token := tc.prefix + random[:tc.length+difference] + tc.suffix
			assert.Equal(t, want, detected("RUN login "+token+" -y"), token)
		}
	}
}

func TestDetectSecrets_LabeledKeys(t *testing.T) {
	const (
		elasticKey = "VnVhQ2ZHY0JDZGJrUW0tZTVhT3g6" +
			"dWkybHAyYXhUTm1zeWFrdzl0dk5udw=="
		grafanaKey = "eyJrIjoiT0tTcG1jUllGTnNNVTJjTDR6VzFsYlJoeHRWZElQb00i" +
			"LCJuIjoiY2kiLCJpZCI6MX0="
	)

	assert.Contains(
		t,
		detected("ENV ELASTIC_API_KEY="+elasticKey),
		"Elastic API Key",
	)
	assert.Contains(
		t,
		detected("ENV GRAFANA_API_KEY="+grafanaKey),
		"Grafana Cloud API Key",
	)
}

func TestDetectSecrets_DatabaseURLs(t *testing.T) {
	const generic = "Database Connection URL with credentials"

	for scheme, want := range map[string]string{
		"postgres":            generic,
		"postgresql":          generic,
		"postgresql+asyncpg":  generic,
		"postgresql+psycopg":  generic,
		"postgresql+psycopg2": generic,
		"mysql+pymysql":       generic,
		"mysql+aiomysql":      generic,
		"mssql+pyodbc":        generic,
		"amqp":                generic,
		"amqps":               generic,
		"mongodb":             generic,
		"redis":               generic,
		"mongodb+srv":         "MongoDB Atlas Connection String",
	} {
		line := "ENV DSN=" + scheme + "://app:hunter2@db.example.com/app"
		assert.Equal(t, []string{want}, detected(line), line)
	}
}

func TestDetectSecrets_DatabaseURLsWithoutPassword(t *testing.T) {
	for _, line := range []string{
		"ENV DSN=postgresql+asyncpg://db/app",
		"ENV DSN=postgresql+asyncpg://db:5432/app",
		"ENV DSN=postgresql+asyncpg://app@db:5432/app",
		"ENV DSN=amqps://mq:5671/",
	} {
		assert.Empty(t, detected(line), line)
	}
}

func TestDetectSecrets_OncePerPattern(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	assert.Len(t, DetectSecrets(key, "nothing", key), 1)
	assert.Empty(t, DetectSecrets())
}

func TestSecretPatterns_DescriptionsAreUnique(t *testing.T) {
	seen := make(map[string]bool)
	for _, pattern := range SecretPatterns {
		assert.False(t, seen[pattern.Description], pattern.Description)
		seen[pattern.Description] = true
	}
}

func TestSensitiveEnvNames(t *testing.T) {
	names := []string{
		"ALIBABA_CLOUD_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID",
		"CLOUDINARY_URL", "COCKROACHDB_URL", "CONNECTION_STRING",
		"DATABASE_URL", "DB_URL", "DISCORD_WEBHOOK", "GITHUB_PAT",
		"GPG_PRIVATE_KEY", "GPG_SIGNING_KEY", "MONGODB_URI", "MONGODB_URL",
		"REDIS_URL", "SLACK_WEBHOOK", "SLACK_WEBHOOK_URL",
		"SUMOLOGIC_ACCESS_ID", "TEAMS_WEBHOOK", "TEAMS_WEBHOOK_URL",
	}
	assert.Equal(t, names, slices.Sorted(maps.Keys(SensitiveEnvNames)))

	for _, name := range names {
		assert.True(t, IsSensitiveEnvName(name), name)
		assert.True(t, IsSensitiveEnvName(" "+strings.ToLower(name)), name)

		looksLikeOne := credentialName.MatchString(name) &&
			!settingName.MatchString(name)
		assert.False(t, looksLikeOne, "%s needs no entry", name)
	}
}

func TestIsSensitiveEnvName(t *testing.T) {
	for _, name := range []string{
		"PASSWORD", "DB_PASSWORD", "MYSQL_ROOT_PASSWORD", "MYPASSWORD",
		"PASSWD", "MYSQL_PASSWD", "PASS", "SECRET", "TOKEN", "APIKEY",
		"PRIVATEKEY", "ACCESSTOKEN", "AUTHTOKEN", "APITOKEN", "ACCESSKEY",
		"MASTERKEY", "SIGNINGKEY", "DOCKER_AUTH", "AWS_API_KEY",
		"KEY", "ACCESSTOKEN_PROD",
		"PGPASSWORD", "spring.datasource.password", "SMTP_PASS",
		"RABBITMQ_DEFAULT_PASS", "DB_PWD", "APP_KEY", "API_KEY_2",
		"STRIPE_API_KEY_LIVE", "SECRET_KEY_BASE", "JWT_SECRET",
		"SERVICE_AUTH_TOKEN", "VAULT_DEV_ROOT_TOKEN_ID", "VAULT_TOKEN",
		"NEO4J_AUTH", "SSH_PRIVATE_KEY", "KEYCLOAK_ADMIN_PASSWORD",
		"LDAP_BIND_CREDENTIALS", "DATABASE_URL", "SLACK_WEBHOOK_URL",
		"GPG_PRIVATE_KEY", "GPG_SIGNING_KEY",
		"PASSPHRASE", "SSL_KEY_PASSPHRASE", "KONG_SSL_CERT_KEY_PASSPHRASE",
		"API_TOKENS", "NGROK_AUTHTOKEN", "TS_AUTHKEY",
		"XPACK_SECURITY_ENCRYPTIONKEY", "ENCRYPTION_KEYS", "SIGNING_KEYS",
		"APP_KEYS", "JWT_KEY_BASE64", "TLS_KEY_B64", "GCP_KEY_JSON",
		"SIGNING_KEY_V2", "APP_KEY_OLD", "ENCRYPTION_KEY_PRIMARY",
		"LICENSE_KEY_PROD", "SMTP_PASS_BASE64", "DB_PWD_PROD",
		"HTTP_BASICAUTH", "BASIC_AUTH_USERS", "AUTH_HEADER_VALUE",
		"GPG_KEY_PASSPHRASE", "WORDPRESS_AUTH_SALT",
	} {
		assert.True(t, IsSensitiveEnvName(name), name)
	}
}

func TestIsSensitiveEnvName_Suffixes(t *testing.T) {
	for _, suffix := range []string{
		"BASE64", "B64", "HEX", "PEM", "JSON", "DATA", "VALUE", "USERS",
		"SALT", "V2", "OLD", "NEW", "CURRENT", "PREVIOUS", "PRIMARY",
		"SECONDARY", "PROD", "PRODUCTION", "STAGING", "DEV", "TEST", "LIVE",
		"2", "PROD_V2_1",
	} {
		name := "APP_KEY_" + suffix
		assert.True(t, IsSensitiveEnvName(name), name)
		name = "PUBLIC_KEY_" + suffix
		assert.False(t, IsSensitiveEnvName(name), name)
	}

	for _, suffix := range []string{
		"FILE", "PATH", "DIR", "URL", "URI", "ENDPOINT", "REGION", "NAME",
		"VAR", "PREFIX", "HEADER", "REALM", "ISSUER", "AUDIENCE", "TYPE",
		"MODE", "METHOD", "ALGORITHM", "POLICY", "PROVIDER", "BACKEND",
		"ENABLED", "REQUIRED", "LENGTH", "SIZE", "LIMIT", "ROUNDS", "TTL",
		"TIMEOUT", "LIFETIME", "SECONDS", "MINUTES", "HOURS", "DAYS",
		"EXPIRY", "EXPIRES_IN",
	} {
		name := "PASSWORD_" + suffix
		assert.False(t, IsSensitiveEnvName(name), name)
	}
}

func TestIsSensitiveEnvName_Identifiers(t *testing.T) {
	for _, name := range []string{
		"AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "AZURE_CLIENT_ID",
		"PLAID_CLIENT_ID", "OCI_CLI_USER", "FIREBASE_CLIENT_EMAIL",
		"GOOGLE_CLIENT_ID", "SENTRY_DSN",
	} {
		assert.False(t, IsSensitiveEnvName(name), name)
	}
}

func TestIsSensitiveEnvName_Settings(t *testing.T) {
	for _, name := range []string{
		"POSTGRES_PASSWORD_FILE", "GF_SECURITY_ADMIN_PASSWORD__FILE",
		"OCI_CLI_KEY_FILE", "AWS_SHARED_CREDENTIALS_FILE", "SECRETS_DIR",
		"PRIVATE_KEY_PATH", "KEYCLOAK_URL", "AUTHOR", "MONKEY",
		"ACCESS_LOG", "POSTGRES_HOST_AUTH_METHOD",
		"ACCESS_TOKEN_EXPIRE_MINUTES", "JWT_TOKEN_EXPIRES_IN",
		"TOKEN_TTL", "TOKEN_URL", "SECRET_NAME", "APP_SECRET_MODE",
		"PASSWORD_MIN_LENGTH", "REGISTRY_AUTH_HTPASSWD_REALM",
		"TOKENIZERS_PARALLELISM", "MAX_TOKENS", "CACHE_KEY_PREFIX",
		"VITE_TURNSTILE_SITE_KEY", "STRIPE_PUBLISHABLE_KEY",
		"SSH_PUBLIC_KEY", "GPG_KEY", "GPG_COUCH_KEY", "PWD", "PATH", "",
		"SSH_KEY_PASSPHRASE_FILE", "GPG_KEYS", "SSH_AUTHORIZED_KEYS",
		"JWT_PUBLIC_KEY_BASE64", "TURNSTILE_SITE_KEY_PROD",
		"KMS_KEY_ID", "SIGNING_KEY_ID", "KEY_VAULT_NAME", "KEYSPACE",
		"FOREIGN_KEY_CHECKS", "BASIC_AUTH_USER", "AUTH_HEADER",
		"MAX_OUTPUT_TOKENS", "TOKENS_PER_MINUTE", "OLDPWD", "BYPASS",
	} {
		assert.False(t, IsSensitiveEnvName(name), name)
	}
}

func TestMayBeSecret(t *testing.T) {
	for _, value := range []string{
		"", "true", "True", "false", "yes", "no", "on", "off", "0", "1",
		"none", "null", "~", "enabled", "disabled", "basic", "htpasswd",
		"/run/secrets/db_password",
		"/certs/server.key", "./certs/tls.key", "~/.ssh/id_rsa",
		"/key.json", "certs/es01/es01.key", "/etc/ssl/private/",
		"/opt/jdk-21.0.5+11/conf/server.key",
		"server.pem", "server.crt", "client.p12", "client.pfx",
		"keystore.jks", "password.txt", "SERVER.KEY",
	} {
		assert.False(t, MayBeSecret(value), value)
	}
	for _, value := range []string{
		"hunter2", "123456", "10", "changeme", "postgres",
		"neo4j/hunter2", "admin:hunter2", "/K7MDENGbPxRfiCYEXAMPLEKEY",
		"/Kz3nQe8YbT5r0a7mH2vLwXc4/9sJdF1gUiPoRtEyWq=",
		"/aaaaaaaaaaaaaa/aaaaaa==", "/aaaaaaaaaaaaaa/aaaaaa+a",
	} {
		assert.True(t, MayBeSecret(value), value)
	}
}

func TestMayBeSecret_Base64LikeAPath(t *testing.T) {
	const (
		wantCases = 500
		wantShare = 0.9
	)
	random := rand.New(rand.NewPCG(3, 4))

	for _, size := range []int{16, 24, 32, 48, 64} {
		cases, caught := 0, 0
		for cases < wantCases {
			key := make([]byte, size)
			for i := range key {
				key[i] = byte(random.IntN(256))
			}
			value := base64.StdEncoding.EncodeToString(key)
			if value[0] != '/' || strings.Count(value, "/") == 1 {
				continue
			}
			cases++
			if MayBeSecret(value) {
				caught++
			}
		}
		share := float64(caught) / wantCases
		assert.Greater(t, share, wantShare, "%d bytes", size)
	}
}

func TestMayBeSecret_Addresses(t *testing.T) {
	for _, address := range []string{
		"redis://redis:6379/0",
		"Redis://redis:6379/0",
		"postgres://db:5432/app",
		"postgres://app@db:5432/app?sslmode=require",
		"postgres://app:@db/app",
		"postgresql+asyncpg://db/app",
		"postgres:///app?host=/var/run/postgresql",
		"mongodb://m1:27017,m2:27017/app?authSource=admin&replicaSet=rs0",
		"redis://a:6379,redis://b:6379",
		"sqlite:////data/app.db",
		"sqlite::memory:",
		"file:./dev.db",
		"jdbc:postgresql://db:5432/app",
		"jdbc:mysql://db/app?user=app&allowPublicKeyRetrieval=true",
		"jdbc:sqlserver://db:1433;databaseName=app;encrypt=true",
		"jdbc:oracle:thin:@//db:1521/app",
		"jdbc:oracle:thin:@db:1521:ORCL",
		"jdbc:h2:mem:test;DB_CLOSE_DELAY=-1;USER=sa;PASSWORD=",
		"http://chat:8080",
		"https://chat.example/",
	} {
		assert.False(t, MayBeSecret(address), address)
	}
	for _, address := range []string{
		"postgres://app:hunter2@db/app",
		"postgres://app:p@ss/w#rd?@db/app",
		"postgres://app:${DB_PASSWORD}@db/app",
		"redis://:hunter2@redis:6379/0",
		"mongodb://app:hunter2@m1:27017,m2:27017/app",
		"postgres://db/app?user=app&password=hunter2",
		"jdbc:postgresql://app:hunter2@db/app",
		"jdbc:postgresql://db/app?user=app&password=hunter2",
		"jdbc:sqlserver://db:1433;user=sa;password=hunter2",
		"jdbc:oracle:thin:scott/tiger@//db:1521/app",
		"JDBC:ORACLE:THIN:scott/tiger@//db:1521/app",
		"https://chat.example/hooks/t0ken",
		"HTTP://chat.example/hooks/t0ken",
		"https://chat.example?token=t0ken",
		"https://chat.example/?sig=t0ken",
		"https://t0ken@chat.example",
	} {
		assert.True(t, MayBeSecret(address), address)
	}
}

func TestHoldsCredential(t *testing.T) {
	for _, text := range []string{
		"", "prefix-", "://:@:/", "postgres://app:@db/app",
		"https://chat.example/hooks/", "https://chat.example/?token=",
		"Server=db;Password=;Timeout=30", "?ssl_password=true",
		"postgres://secret-db/app?sslmode=require",
	} {
		assert.False(t, HoldsCredential(text), text)
	}
	for _, text := range []string{
		"://app:hunter2@/", "postgres://:hunter2@db/app",
		"https:///?token=t0ken", "Server=;Password=hunter2",
		"Password=hunter2;Server=",
	} {
		assert.True(t, HoldsCredential(text), text)
	}
}

func TestHoldsCredential_NestedAddresses(t *testing.T) {
	const (
		depth = 20_000
		limit = 10 * time.Second
	)
	assert.False(t, HoldsCredential("a://db?password=https://b/db"))
	assert.True(t, HoldsCredential("a://db?password=b://app:hunter2@db"))

	isFound := make(chan bool, 1)
	go func() {
		isFound <- HoldsCredential(strings.Repeat("a://?password=", depth))
	}()
	select {
	case found := <-isFound:
		assert.False(t, found)
	case <-time.After(limit):
		t.Fatalf("no result for %d addresses after %s", depth, limit)
	}
}

func isRandom(value string) bool {
	return IsHighEntropyString(
		value,
		config.MinSecretLength,
		config.MinEntropyForSecret,
	)
}

func TestIsHighEntropyString_RandomTokens(t *testing.T) {
	const (
		alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
			"abcdefghijklmnopqrstuvwxyz0123456789"
		tokens    = 2000
		wantShare = 0.8
	)
	random := rand.New(rand.NewPCG(1, 2))

	for length := config.MinSecretLength; length <= 64; length++ {
		caught := 0
		for range tokens {
			token := make([]byte, length)
			for i := range token {
				token[i] = alphabet[random.IntN(len(alphabet))]
			}
			if isRandom(string(token)) {
				caught++
			}
		}
		share := float64(caught) / tokens
		assert.Greater(t, share, wantShare, "%d characters", length)
	}
}

func TestIsHighEntropyString_Encodings(t *testing.T) {
	for _, value := range []string{
		"aB3xK9mP2qL5nR8t",
		"FoQ7PaTZqWaftrZ7zvAK",
		"3q2+7wXz9uB1cD4eF5gH6A==",
		"Zk3_x-Q8vT1mWq5Lr7Yb2w",
		"P4ssw0rdP4ssw0rd",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	} {
		assert.True(t, isRandom(value), value)
	}
}

func TestIsHighEntropyString_OrdinaryValues(t *testing.T) {
	for _, value := range []string{
		"",
		"aB3xK9mP2qL5nR8",
		"production-us-east-1",
		"MyApplication2024",
		"CustomerOrders2024",
		"Ubuntu-24.04-LTS",
		"PostgreSQL-16.4-1",
		"Python-3.12.7.tgz",
		"x86_64-Linux-GNU",
		"jdk-21.0.5+11-LTS",
		"DotNet8-SDK-Alpine3.20",
		"Java17-OpenJDK-HotSpot",
		"EC2InstanceType2a",
		"Llama-3.1-70B-Instruct",
		"BAAI/bge-small-en-v1.5",
		"Microsoft.AspNetCore.App-9.0.1",
		"/usr/share/GeoIP/GeoLite2-City.mmdb",
		uuid,
		commitHash,
		sha256Sum,
		sha512Sum,
		strings.ToUpper(commitHash),
	} {
		assert.False(t, isRandom(value), value)
	}
}
