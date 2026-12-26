/*
©AngelaMos | 2026
compose_test.go

Tests: ComposeAnalyzer against the forms Docker Compose accepts

Compose files spell the same setting in many ways: anchors and merge
keys, YAML 1.1 booleans, variables with inline defaults, home-relative
paths. Every case starts from a service that has no findings, so what is
reported comes from the lines the case adds.

Tests:
  TestCompose_HardenedServiceIsClean - the shared starting point
  TestCompose_AnchoredSettings - aliases and merge keys are followed
  TestCompose_AnchoredLimits - hardening set through an anchor counts
  TestCompose_MergePrecedence - local keys and earlier sources win
  TestCompose_AnchoredLocation - findings point at the text to change
  TestCompose_RecursiveAliasesTerminate - alias bombs and cycles
  TestCompose_AllCapabilities - cap_add ALL is critical
  TestCompose_BooleanSpellings - privileged and read_only
  TestCompose_InlineDefaultsAreInEffect - defaults apply to settings
  TestCompose_HostNamespaces - each one a service can share with the host
  TestCompose_HomeDirectoryMounts - paths relative to the home directory
  TestCompose_TimeZoneMounts - the usual way to share the host's time zone
  TestCompose_RuntimeSocketMounts - sockets and the directories they are in
  TestCompose_VolumesAreNotHostPaths - anonymous and named volumes
  TestCompose_Limits - zero and negative values limit nothing
  TestCompose_PrivilegedPorts - every way to publish a port
  TestCompose_BindsToAllInterfaces - both syntaxes, IPv4 and IPv6
  TestCompose_RootUser - root with and without a group, and no user at all
  TestCompose_VariableReferencesAreNotSecrets - values set elsewhere
  TestCompose_SettingsAreNotSecrets - switches, file names, and variables
that describe a credential
  TestCompose_LiteralsAreSecrets - values written in the file
  TestCompose_UnreadFiles - include and extends name files that hold more
of the service than this one
  TestCompose_NothingUnread - a service of the same file is not a gap
  TestCompose_FilesWithoutServices - nothing to analyze is an error
  TestCompose_SeveralDocuments - a second document is not skipped

Connects to:
  compose.go - ComposeAnalyzer under test
  helpers_test.go - inline compose files and finding lookups
*/

package analyzer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const hardenedService = `services:
  web:
    image: nginx:1.27
    user: "1000:1000"
    read_only: true
    mem_limit: 128m
    cpus: 1
    pids_limit: 100
`

func withEnvironment(entry string) string {
	return hardenedService + "    environment:\n      " + entry + "\n"
}

func TestCompose_HardenedServiceIsClean(t *testing.T) {
	findings := analyzeCompose(t, hardenedService)
	assert.Empty(t, findings, describe(findings))
}

func TestCompose_AnchoredSettings(t *testing.T) {
	findings := analyzeCompose(t, `
x-base: &base
  image: nginx:1.27
  privileged: true
  network_mode: host
  cap_add: &caps [SYS_ADMIN]
  volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
x-environment: &environment
  DB_PASSWORD: hunter2-prod
x-socket: &socket /var/run/docker.sock:/docker.sock
services:
  merged:
    <<: *base
    environment: *environment
  aliased: *base
  merged_from_list:
    <<: [*base]
  aliased_items:
    cap_add: *caps
    volumes: [*socket]
`)

	for ruleID, want := range map[string]int{
		"CIS-5.5":  3,
		"CIS-5.10": 3,
		"CIS-5.4":  4,
		"CIS-5.32": 4,
		"CIS-4.10": 1,
	} {
		assert.Len(
			t,
			byRule(findings, ruleID),
			want,
			"%s in\n%s",
			ruleID,
			describe(findings),
		)
	}
}

func TestCompose_AnchoredLimits(t *testing.T) {
	findings := analyzeCompose(t, `
x-hardening: &hardening
  user: "1000:1000"
  read_only: true
  mem_limit: 128m
  cpus: 1
  pids_limit: 100
services:
  web:
    <<: *hardening
    image: nginx:1.27
`)
	assert.Empty(t, findings, describe(findings))
}

func TestCompose_MergePrecedence(t *testing.T) {
	const anchors = `
x-open: &open
  privileged: true
x-closed: &closed
  privileged: false
`
	testCases := []struct {
		name    string
		service string
		want    int
	}{
		{"local key after the merge", "<<: *open\n    privileged: false", 0},
		{"local key before the merge", "privileged: false\n    <<: *open", 0},
		{"earlier source wins", "<<: [*closed, *open]", 0},
		{"later source loses", "<<: [*open, *closed]", 1},
		{"quoted key is not a merge", `"<<": *open`, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			findings := analyzeCompose(
				t,
				anchors+hardenedService+"    "+tc.service+"\n",
			)
			assert.Len(
				t,
				byRule(findings, "CIS-5.5"),
				tc.want,
				describe(findings),
			)
		})
	}
}

func TestCompose_AnchoredLocation(t *testing.T) {
	findings := analyzeCompose(
		t,
		"x-open: &open\n  privileged: true\n"+hardenedService+
			"    <<: *open\n",
	)

	privileged := byRule(findings, "CIS-5.5")
	require.Len(t, privileged, 1, describe(findings))
	assert.Equal(t, 2, privileged[0].Location.Line)
}

func TestCompose_RecursiveAliasesTerminate(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("x0: &a0 [x, x, x, x, x, x, x, x, x]\n")
	for _, step := range []string{"01", "12", "23", "34", "45", "56", "67"} {
		previous, next := step[:1], step[1:]
		bomb.WriteString("x" + next + ": &a" + next + " [")
		bomb.WriteString(strings.Repeat("*a"+previous+", ", 9))
		bomb.WriteString("]\n")
	}
	bomb.WriteString("loop: &loop {<<: *loop, self: *loop}\n")

	findings := analyzeCompose(
		t,
		bomb.String()+hardenedService+
			"    privileged: true\n    volumes: *a7\n    labels: *loop\n",
	)
	assert.Len(t, byRule(findings, "CIS-5.5"), 1, describe(findings))
}

func TestCompose_AllCapabilities(t *testing.T) {
	for _, spelling := range []string{"ALL", "all", "CAP_ALL"} {
		findings := analyzeCompose(
			t,
			hardenedService+"    cap_add: ["+spelling+"]\n",
		)
		if assert.Len(t, findings, 1, spelling) {
			assert.Equal(t, "CIS-5.4", findings[0].RuleID)
			assert.Equal(t, finding.SeverityCritical, findings[0].Severity)
		}
	}
}

func TestCompose_BooleanSpellings(t *testing.T) {
	writable := strings.Replace(
		hardenedService,
		"    read_only: true\n",
		"",
		1,
	)

	for _, value := range []string{
		"true", "True", "TRUE", "yes", "Yes", "on", "On", "y", `"true"`,
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    privileged: "+value+"\n",
		)
		assert.Len(t, byRule(findings, "CIS-5.5"), 1, "privileged: %s", value)

		findings = analyzeCompose(t, writable+"    read_only: "+value+"\n")
		assert.Empty(t, findings, "read_only: %s", value)
	}

	for _, value := range []string{"false", "False", "no", "off", "n"} {
		findings := analyzeCompose(
			t,
			hardenedService+"    privileged: "+value+"\n",
		)
		assert.Empty(t, findings, "privileged: %s", value)

		findings = analyzeCompose(t, writable+"    read_only: "+value+"\n")
		assert.Len(t, byRule(findings, "CIS-5.13"), 1, "read_only: %s", value)
	}
}

func TestCompose_InlineDefaultsAreInEffect(t *testing.T) {
	testCases := []struct {
		setting string
		ruleID  string
	}{
		{"privileged: ${PRIVILEGED:-true}", "CIS-5.5"},
		{"network_mode: ${NETWORK-host}", "CIS-5.10"},
		{"pid: ${PID_MODE:-host}", "CIS-5.16"},
		{"cap_add: ['${CAPABILITY:-SYS_ADMIN}']", "CIS-5.4"},
		{
			"volumes: ['${SOCKET:-/var/run/docker.sock}:/docker.sock']",
			"CIS-5.32",
		},
	}

	for _, tc := range testCases {
		findings := analyzeCompose(t, hardenedService+"    "+tc.setting+"\n")
		if assert.Len(t, findings, 1, tc.setting) {
			assert.Equal(t, tc.ruleID, findings[0].RuleID)
		}
	}

	for _, setting := range []string{
		"privileged: ${PRIVILEGED:-false}",
		"network_mode: ${NETWORK:-bridge}",
		"network_mode: ${NETWORK}",
		"volumes: ['${PROJECT_ROOT}/etc:/etc/app']",
	} {
		findings := analyzeCompose(t, hardenedService+"    "+setting+"\n")
		assert.Empty(t, findings, setting)
	}
}

func TestCompose_HostNamespaces(t *testing.T) {
	for key, want := range map[string]struct {
		ruleID   string
		severity finding.Severity
	}{
		"network_mode": {"CIS-5.10", finding.SeverityHigh},
		"pid":          {"CIS-5.16", finding.SeverityHigh},
		"ipc":          {"CIS-5.17", finding.SeverityHigh},
		"uts":          {"CIS-5.21", finding.SeverityMedium},
	} {
		findings := analyzeCompose(t, hardenedService+"    "+key+": host\n")
		if assert.Len(t, findings, 1, key) {
			assert.Equal(t, want.ruleID, findings[0].RuleID)
			assert.Equal(t, want.severity, findings[0].Severity)
			assert.Equal(t, 9, findings[0].Location.Line)
		}

		findings = analyzeCompose(t, hardenedService+"    "+key+": ''\n")
		assert.Empty(t, findings, key)
	}
}

func TestCompose_HomeDirectoryMounts(t *testing.T) {
	for _, volume := range []string{
		"~/.ssh:/root/.ssh:ro",
		"$HOME/.aws:/root/.aws",
		"${HOME}/.kube:/root/.kube",
		"${KEYS:-$HOME/.ssh}:/root/.ssh:ro",
		"/home/me/.ssh:/root/.ssh:ro",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    volumes: ['"+volume+"']\n",
		)
		if assert.Len(t, findings, 1, volume) {
			assert.Equal(t, "CIS-5.6", findings[0].RuleID)
			assert.Equal(t, finding.SeverityHigh, findings[0].Severity)
		}
	}

	findings := analyzeCompose(t, hardenedService+`    volumes:
      - type: bind
        source: ~/.docker/config.json
        target: /config.json
`)
	require.Len(t, findings, 1, describe(findings))
	assert.Contains(t, findings[0].Title, "~/.docker/config.json")
}

func TestCompose_TimeZoneMounts(t *testing.T) {
	for _, file := range []string{"/etc/localtime", "/etc/timezone"} {
		findings := analyzeCompose(
			t,
			hardenedService+"    volumes: ['"+file+":"+file+":ro']\n",
		)
		if assert.Len(t, findings, 1, file) {
			assert.Equal(t, "CIS-5.6", findings[0].RuleID)
			assert.Equal(t, finding.SeverityLow, findings[0].Severity)
		}
	}
}

func TestCompose_RuntimeSocketMounts(t *testing.T) {
	for volume, ruleID := range map[string]string{
		"/run/user/1000/docker.sock:/docker.sock":         "CIS-5.32",
		"$XDG_RUNTIME_DIR/docker.sock:/docker.sock":       "CIS-5.32",
		"${XDG_RUNTIME_DIR}/podman/podman.sock:/p.sock":   "CIS-5.32",
		"/run/user/${UID:-1000}/docker.sock:/docker.sock": "CIS-5.32",
		"/run:/host-run":                 "CIS-5.6",
		"/var/run:/var/run":              "CIS-5.6",
		"${XDG_RUNTIME_DIR}:/user-run":   "CIS-5.6",
		"/var/lib:/host-data:ro":         "CIS-5.6",
		"/run/containerd:/containerd:ro": "CIS-5.6",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    volumes: ['"+volume+"']\n",
		)
		if assert.Len(t, findings, 1, volume) {
			assert.Equal(t, ruleID, findings[0].RuleID, volume)
			assert.Equal(
				t,
				finding.SeverityCritical,
				findings[0].Severity,
				volume,
			)
		}
	}

	findings := analyzeCompose(
		t,
		hardenedService+"    volumes: ['/run/docker-cache:/cache']\n",
	)
	assert.Empty(t, byRule(findings, "CIS-5.32"), describe(findings))
}

func TestCompose_VolumesAreNotHostPaths(t *testing.T) {
	for _, volumes := range []string{
		"[/var/lib/postgresql/data]",
		"['pgdata:/var/lib/postgresql/data']",
		"[{type: volume, source: /etc, target: /data}]",
		"[{type: volume, target: /etc}]",
		"[{type: tmpfs, target: /etc}]",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    volumes: "+volumes+"\n",
		)
		assert.Empty(t, findings, volumes)
	}

	for _, volumes := range []string{
		"['/var/lib/docker/volumes:/volumes']",
		"[{type: bind, source: /etc, target: /data}]",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    volumes: "+volumes+"\n",
		)
		assert.Len(t, byRule(findings, "CIS-5.6"), 1, volumes)
	}
}

func TestCompose_Limits(t *testing.T) {
	const service = "services:\n  web:\n    image: nginx:1.27\n" +
		"    user: \"1000:1000\"\n    read_only: true\n    "
	missing := []string{"CIS-5.11", "CIS-5.12", "CIS-5.29"}

	for limits, want := range map[string][]string{
		"mem_limit: 0\n    cpus: 0\n    pids_limit: -1":             missing,
		"mem_limit: 0m\n    cpus: '0.0'\n    pids_limit: 0":         missing,
		"mem_limit: ${MEM:-0}\n    cpus: ''\n    pids_limit: ''":    missing,
		"deploy: {resources: {limits: {cpus: '0', pids: 0}}}":       missing,
		"deploy: {resources: {reservations: {memory: 1g}}}":         missing,
		"cpu_period: 100000\n    cpu_quota: -1\n    cpu_shares: 0":  missing,
		"mem_limit: 1g\n    cpu_quota: 50000\n    pids_limit: 9":    nil,
		"mem_limit: 1g\n    cpu_shares: 512\n    pids_limit: 9":     nil,
		"mem_limit: .5g\n    cpus: 0.5\n    pids_limit: 10":         nil,
		"mem_limit: ${MEM}\n    cpus: $CPUS\n    pids_limit: $PIDS": nil,
		"deploy: {resources: {limits: {" +
			"cpus: '0.5', memory: 1g, pids: 9}}}": nil,
		"mem_limit: 0\n    deploy: {resources: {limits: {" +
			"cpus: '1', memory: 1g, pids: 9}}}": nil,
	} {
		findings := analyzeCompose(t, service+limits+"\n")
		var ruleIDs []string
		for _, f := range findings {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		assert.Equal(t, want, ruleIDs, limits)
	}
}

func TestCompose_PrivilegedPorts(t *testing.T) {
	for port, want := range map[string]string{
		"'80:8080'":                                  "80",
		"'80-81:8080-8081'":                          "80-81",
		"'127.0.0.1:80:8080'":                        "127.0.0.1:80",
		"'127.0.0.1:53:53/udp'":                      "127.0.0.1:53/udp",
		"'[::1]:80:8080'":                            "[::1]:80",
		"'${WEB_PORT:-80}:8080'":                     "80",
		"'53:53/udp'":                                "53/udp",
		"{target: 8080, published: 80}":              "80",
		"{target: 8080, published: '80'}":            "80",
		"{target: 8080, published: '80-81'}":         "80-81",
		"{target: 53, published: 53, protocol: udp}": "53/udp",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    ports:\n      - "+port+"\n",
		)
		if assert.Len(t, findings, 1, port) {
			assert.Equal(t, "DS-COMPOSE-PRIVPORT", findings[0].RuleID)
			assert.Equal(
				t,
				"Service 'web' exposes privileged port "+want,
				findings[0].Title,
			)
			assert.Equal(t, 10, findings[0].Location.Line)
		}
	}

	for _, port := range []string{
		"'80'", "'8080:80'", "'1024:80'", "'127.0.0.1::80'",
		"'${WEB_PORT}:80'", "'[::1]:8080:80'", "{target: 80}",
		"{target: 80, published: 8080}",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    ports:\n      - "+port+"\n",
		)
		assert.Empty(t, findings, port)
	}
}

func TestCompose_BindsToAllInterfaces(t *testing.T) {
	for port, want := range map[string]string{
		"'0.0.0.0:8080:80'":     "80 to 0.0.0.0:8080",
		"'0.0.0.0:5353:53/udp'": "53/udp to 0.0.0.0:5353",
		"'0.0.0.0::80'":         "80 to 0.0.0.0",
		"'[::]:8080:80'":        "80 to [::]:8080",
		"{target: 80, published: 8080, host_ip: 0.0.0.0}": "80 to 0.0.0.0:8080",
		"{target: 80, published: 8080, host_ip: '::'}":    "80 to [::]:8080",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    ports:\n      - "+port+"\n",
		)
		if assert.Len(t, findings, 1, port) {
			assert.Equal(t, "DS-COMPOSE-BIND", findings[0].RuleID)
			assert.Equal(
				t,
				"Service 'web' binds container port "+want,
				findings[0].Title,
			)
		}
	}
	for _, port := range []string{
		"'8080:80'",
		"'127.0.0.1:8080:80'",
		"{target: 80, published: 8080, host_ip: '::1'}",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    ports:\n      - "+port+"\n",
		)
		assert.Empty(t, findings, port)
	}
}

func TestCompose_RootUser(t *testing.T) {
	as := func(user string) string {
		return strings.Replace(hardenedService, "1000:1000", user, 1)
	}

	for user, title := range map[string]string{
		"root":         "Service 'web' explicitly runs as root",
		"0":            "Service 'web' explicitly runs as root",
		"root:root":    "Service 'web' explicitly runs as root",
		"0:0":          "Service 'web' explicitly runs as root",
		"root:app":     "Service 'web' explicitly runs as root",
		"0:1000":       "Service 'web' explicitly runs as root",
		"${USER:-0}":   "Service 'web' explicitly runs as root",
		"":             "Service 'web' does not specify user",
		"${APP_USER-}": "Service 'web' does not specify user",
	} {
		findings := analyzeCompose(t, as(user))
		if assert.Len(t, findings, 1, user) {
			assert.Equal(t, "CIS-4.1", findings[0].RuleID, user)
			assert.Equal(t, title, findings[0].Title, user)
		}
	}
	for _, user := range []string{
		"1000", "1000:0", "app:root", "rootless", "${UID}:${GID}",
	} {
		assert.Empty(t, analyzeCompose(t, as(user)), user)
	}
}

func TestCompose_VariableReferencesAreNotSecrets(t *testing.T) {
	for _, entry := range []string{
		"DB_PASSWORD: ${DB_PASSWORD}",
		"DB_PASSWORD: $DB_PASSWORD",
		"DB_PASSWORD: ${DB_PASSWORD:-}",
		"DB_PASSWORD: ${DB_PASSWORD:-${ROOT_PASSWORD}}",
		"DB_PASSWORD: ${DB_PASSWORD:?DB_PASSWORD must be set}",
		"DB_PASSWORD: ${DB_PASSWORD?DB_PASSWORD must be set}",
		"- DB_PASSWORD=${DB_PASSWORD:?DB_PASSWORD must be set}",
		"- DB_PASSWORD",
		"DB_PASSWORD:",
		"API_KEY: prefix-${API_KEY}",
		"DATABASE_URL: postgresql://app:${DB_PASSWORD}@db/app",
		"DATABASE_URL: postgresql://${DB_USER:-app}:${DB_PASSWORD}@db/app",
		"DATABASE_URL: postgresql://app@db:5432/app",
		"REDIS_URL: redis://redis:6379/0",
		"REDIS_URL: ${REDIS_URL:-redis://redis:6379/0}",
		"SLACK_WEBHOOK_URL: http://chat:8080",
		"SLACK_WEBHOOK_URL: http://bot:${CHAT_PASSWORD}@chat:8080",
		"SLACK_WEBHOOK_URL: https://chat.example/hooks/${CHAT_TOKEN}",
		"CONNECTION_STRING: Server=db;Password=${DB_PASSWORD};Timeout=30",
		"MONGODB_URI: mongodb://m1:27017,m2:27017/app?replicaSet=rs0",
		"DATABASE_URL: jdbc:postgresql://db:5432/app",
		"DATABASE_URL: jdbc:mysql://db/app?user=app&password=${DB_PASSWORD}",
	} {
		findings := analyzeCompose(t, withEnvironment(entry))
		assert.Empty(t, findings, "%s\n%s", entry, describe(findings))
	}
}

func TestCompose_SettingsAreNotSecrets(t *testing.T) {
	for _, entry := range []string{
		"POSTGRES_PASSWORD_FILE: /run/secrets/db_password",
		"- POSTGRES_PASSWORD_FILE=/run/secrets/db_password",
		"GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/gcp",
		"GOOGLE_APPLICATION_CREDENTIALS: /key.json",
		"REGISTRY_HTTP_TLS_KEY: /certs/domain.key",
		"REGISTRY_AUTH: htpasswd",
		"xpack.security.http.ssl.key: certs/es01/es01.key",
		`MYSQL_ALLOW_EMPTY_PASSWORD: "yes"`,
		`MYSQL_RANDOM_ROOT_PASSWORD: "1"`,
		"NEO4J_AUTH: none",
		"POSTGRES_HOST_AUTH_METHOD: scram-sha-256",
		"KEYCLOAK_URL: http://keycloak:8080/auth",
		"AUTHOR: someone",
		"MONKEY: banana",
		"ACCESS_LOG: /dev/stdout",
		"ACCESS_TOKEN_EXPIRE_MINUTES: 30",
		"IMAGE_CHECKSUM: 0e9a10afa0d2d77607bcc418182cf670f7d10395b604a6b7" +
			"0b2f6bd778a809f835b68bdbab62573373834cad8f3d71b2",
		"TENANT: 123e4567-e89b-12d3-a456-426614174000",
	} {
		findings := analyzeCompose(t, withEnvironment(entry))
		assert.Empty(t, findings, "%s\n%s", entry, describe(findings))
	}
}

func TestCompose_LiteralsAreSecrets(t *testing.T) {
	for _, entry := range []string{
		"DB_PASSWORD: hunter2",
		"DB_PASSWORD: ${DB_PASSWORD:-hunter2}",
		"DB_PASSWORD: ${DB_PASSWORD-hunter2}",
		"DB_PASSWORD: ${DB_PASSWORD:-${ROOT_PASSWORD:-hunter2}}",
		"DB_PASSWORD: ${USE_DEFAULT:+hunter2}",
		"DB_PASSWORD: $$hunter2",
		"- DB_PASSWORD=${DB_PASSWORD:-hunter2}",
		"DATABASE_URL: postgresql://app:hunter2@db/app",
		"DATABASE_URL: postgresql://${DB_USER}:hunter2@db/app",
		"DATABASE_URL: postgresql://app:${DB_PASSWORD:-hunter2}@db/app",
		"DATABASE_URL: postgresql+asyncpg://app:hunter2@db/app",
		"REDIS_URL: redis://:hunter2@redis:6379/0",
		"SLACK_WEBHOOK_URL: https://chat.example/hooks/t0ken",
		"SLACK_WEBHOOK_URL: https://chat.example/?token=t0ken",
		"SLACK_WEBHOOK_URL: https://t0ken@chat.example",
		"RABBITMQ_DEFAULT_PASS: hunter2",
		"NEO4J_AUTH: neo4j/hunter2",
		"VAULT_DEV_ROOT_TOKEN_ID: dev-root-token",
		"POSTGRES_PASSWORD: 123456",
		"SSL_KEY_PASSPHRASE: hunter2",
		`JWT_SECRET: "/Kz3nQe8YbT5r0a7mH2vLwXc4/9sJdF1gUiPoRtEyWq="`,
		"DATABASE_URL: jdbc:mysql://db/app?user=app&password=hunter2",
		"DATABASE_URL: jdbc:mysql://${DB_HOST}/app?password=hunter2",
		"CONNECTION_STRING: Server=${DB_HOST};Password=hunter2",
	} {
		findings := analyzeCompose(t, withEnvironment(entry))
		assert.NotEmpty(t, byRule(findings, "CIS-4.10"), entry)
	}
}

func TestCompose_UnreadFiles(t *testing.T) {
	const (
		web = "services:\n  web:\n    privileged: true\n"
		api = "  api:\n"
	)

	for content, want := range map[string][]string{
		"include: [db.yml, ../cache.yml]\n" + web: {"db.yml", "../cache.yml"},
		"include:\n  - path: db.yml\n    env_file: db.env\n" + web: {
			"db.yml",
		},
		"include:\n  - path: [db.yml, override.yml]\n" + web: {
			"db.yml", "override.yml",
		},
		"include: ['${DB_FILE:-db.yml}', '${CACHE_FILE}']\n" + web: {
			"db.yml", "${CACHE_FILE}",
		},
		web + "    extends: {file: base.yml, service: app}\n": {"base.yml"},
		web + "    extends: {file: base.yml, service: app}\n" +
			api + "    extends: {file: base.yml, service: app}\n": {
			"base.yml",
		},
		"x-base: &base {extends: {file: base.yml, service: app}}\n" +
			web + "    <<: *base\n": {"base.yml"},
		"include: [db.yml]\n" + web +
			"    extends: {file: base.yml, service: app}\n": {
			"db.yml", "base.yml",
		},
	} {
		path := writeFile(t, "compose.yml", content)
		findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
		assert.Len(t, byRule(findings, "CIS-5.5"), 1, content)

		joined, isJoined := err.(interface{ Unwrap() []error })
		if !assert.True(t, isJoined, content) {
			continue
		}
		var files []string
		for _, unread := range joined.Unwrap() {
			file, advice, _ := strings.Cut(unread.Error(), ": ")
			files = append(files, file)
			assert.Contains(t, advice, "docker compose config")
		}
		assert.Equal(t, want, files, content)
	}
}

func TestCompose_NothingUnread(t *testing.T) {
	const app = "  app:\n    image: nginx:1.27\n"

	for _, content := range []string{
		"include:\n" + hardenedService,
		"include: []\n" + hardenedService,
		hardenedService + "    extends: app\n" + app,
		hardenedService + "    extends: {service: app}\n" + app,
		hardenedService + "    extends: {file: '', service: app}\n" + app,
		hardenedService + "    extends:\n" +
			"      file: compose.yml\n      service: app\n" + app,
		hardenedService + "    extends:\n" +
			"      file: ./compose.yml\n      service: app\n" + app,
	} {
		path := writeFile(t, "compose.yml", content)
		_, err := NewComposeAnalyzer(path).Analyze(t.Context())
		assert.NoError(t, err, content)
	}
}

func TestCompose_FilesWithoutServices(t *testing.T) {
	path := writeFile(t, "compose.yml", "include: [web/compose.yml]\n")
	findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
	assert.ErrorContains(t, err, "web/compose.yml")
	assert.Empty(t, findings)

	for name, content := range map[string]string{
		"empty file":      "",
		"comments only":   "# nothing here\n",
		"empty services":  "services: {}\n",
		"missing body":    "services:\n",
		"version 1 file":  "web:\n  image: nginx\n  privileged: true\n",
		"kubernetes file": "kind: Pod\nspec: {hostPID: true}\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeFile(t, "compose.yml", content)
			findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "services")
			assert.Empty(t, findings)
		})
	}
}

func TestCompose_SeveralDocuments(t *testing.T) {
	path := writeFile(
		t,
		"compose.yml",
		hardenedService+"---\nservices: {web: {privileged: true}}\n",
	)
	findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "document")
	assert.Empty(t, findings)
}
