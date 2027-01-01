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
  TestCompose_SharedLists - many services may use one list, but not so many
that the findings would fill the memory
  TestCompose_AllCapabilities - cap_add ALL is critical
  TestCompose_BooleanSpellings - privileged and read_only
  TestCompose_InlineDefaultsAreInEffect - defaults apply to settings
  TestCompose_HostNamespaces - each one a service can share with the host
  TestCompose_SecurityProfiles - switched off, in both spellings
  TestCompose_HomeDirectoryMounts - paths relative to the home directory
  TestCompose_TimeZoneMounts - the usual way to share the host's time zone
  TestCompose_RuntimeSocketMounts - sockets and the directories they are in
  TestCompose_VolumesAreNotHostPaths - anonymous and named volumes
  TestCompose_MergedFileMounts - Compose prints a source that starts with a
variable as a volume
  TestCompose_Limits - zero, null, and negative values limit nothing
  TestCompose_PrivilegedPorts - every way to publish a port
  TestCompose_BindsToAllInterfaces - both syntaxes, IPv4 and IPv6
  TestCompose_RootUser - root with and without a group, and no user at all
  TestCompose_VariableReferencesAreNotSecrets - values set elsewhere
  TestCompose_SettingsAreNotSecrets - switches, file names, and variables
that describe a credential
  TestCompose_LiteralsAreSecrets - values written in the file
  TestCompose_APISocket - use_api_socket mounts the Docker socket too
  TestCompose_InitContainers - what a pre_start step sets itself
  TestCompose_InheritedSettings - what it takes from its service is reported
once, for the service
  TestCompose_InheritedProtection - and counts as set, except for deploy
  TestCompose_MemoryGrowth - hundreds of steps or nested merge keys neither
copy hundreds of settings nor repeat what is found in them
  TestCompose_TimeGrowth - thousands of steps do not each search thousands of
settings of their service
  TestCompose_Hooks - commands that Compose runs in the container of a
service, like docker exec
  TestCompose_WatchSections - develop and its former name, x-develop
  TestCompose_WatchActions - only sync+exec runs the command, but a secret is
in the file with any action
  TestCompose_Locations - a finding points at the line of the setting, not at
the service, the hook, or the first entry of a list
  TestCompose_MissingSettingLocations - or at the start of the container that
lacks one
  TestCompose_Jobs - containers outside of services
  TestCompose_Providers - without an image there is no container that could
lack something, but what is set counts
  TestCompose_ExtendedProviders - and another service can take it over
  TestCompose_RemovedSettings - what an override file resets is not set, and
neither is null
  TestCompose_ResetWithinOverride - where Compose does not look for !reset
  TestCompose_RemovedSecrets - they are in the file all the same, and one
that is also in use is reported once
  TestCompose_UnreadFiles - include and extends name files that hold more
of the service than this one
  TestCompose_NothingUnread - a service of the same file is not a gap
  TestCompose_RemovedServices - an override file may leave none to check
  TestCompose_FilesWithoutServices - nothing to analyze is an error
  TestCompose_SeveralDocuments - a second document is not skipped

Connects to:
  compose.go - ComposeAnalyzer under test
  helpers_test.go - inline compose files and finding lookups
*/

package analyzer

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/parser"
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
x-key: &key privileged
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
  aliased_key:
    *key : true
`)

	for ruleID, want := range map[string]int{
		"CIS-5.5":  4,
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

func numbered(line string, count int) string {
	var lines strings.Builder
	for i := range count {
		fmt.Fprintf(&lines, line, i)
	}
	return lines.String()
}

func TestCompose_SharedLists(t *testing.T) {
	const manyServices = 400
	shared := func(key, item string, count int) string {
		return "x-list: &list [" + strings.Repeat(item+", ", count) + "]\n" +
			"services:\n" + numbered("  s%d: {"+key+": *list}\n", manyServices)
	}
	etc := "x-etc: &etc [" + strings.Repeat("'/etc:/etc', ", 50) + "]\n"
	longText := "TEXT=" + strings.Repeat("a", 16_000)

	findings := analyzeCompose(t, shared("volumes", "'/etc:/etc'", 100))
	assert.Equal(t, manyServices*100, len(byRule(findings, "CIS-5.6")))

	for name, content := range map[string]string{
		"init containers": shared("pre_start", "{}", 400),
		"hooks":           shared("post_start", "{user: root}", 400),
		"volumes":         shared("volumes", "'/etc:/etc'", 400),
		"nested volumes":  etc + shared("pre_start", "{volumes: *etc}", 10),
		"long variable":   shared("environment", longText, 1),
	} {
		path := writeFile(t, "compose.yml", content)
		findings, err := NewComposeAnalyzer(path).Analyze(t.Context())
		assert.ErrorContains(t, err, "values", name)
		assert.Zero(t, len(findings), name)
	}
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

func TestCompose_SecurityProfiles(t *testing.T) {
	for option, ruleID := range map[string]string{
		"seccomp:unconfined":  "CIS-5.22",
		"seccomp=unconfined":  "CIS-5.22",
		"apparmor:unconfined": "CIS-5.2",
		"apparmor=unconfined": "CIS-5.2",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    security_opt:\n      - "+option+"\n",
		)
		if assert.Len(t, findings, 1, option) {
			assert.Equal(t, ruleID, findings[0].RuleID, option)
			assert.Equal(t, finding.SeverityHigh, findings[0].Severity)
			assert.Equal(t, 10, findings[0].Location.Line, option)
		}
	}

	findings := analyzeCompose(t, hardenedService+"    security_opt: "+
		"['seccomp:builtin', 'seccomp=./profile.json', "+
		"'apparmor=docker-default', 'no-new-privileges:true']\n")
	assert.Empty(t, findings, describe(findings))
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
		"[{type: volume, source: etc, target: /data}]",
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

func TestCompose_MergedFileMounts(t *testing.T) {
	for source, ruleID := range map[string]string{
		"$HOME/.aws":                      "CIS-5.6",
		"${HOME}/.ssh":                    "CIS-5.6",
		"${ETC:-/etc}":                    "CIS-5.6",
		"${XDG_RUNTIME_DIR}/docker.sock":  "CIS-5.32",
		"${SOCKET:-/var/run/docker.sock}": "CIS-5.32",
	} {
		findings := analyzeCompose(t, hardenedService+"    volumes:\n"+
			"      - source: "+source+"\n"+
			"        target: /data\n"+
			"        type: volume\n"+
			"        volume: {}\n",
		)
		if assert.Len(t, findings, 1, source) {
			assert.Equal(t, ruleID, findings[0].RuleID, source)
		}
	}
}

func TestCompose_Limits(t *testing.T) {
	const service = "services:\n  web:\n    image: nginx:1.27\n" +
		"    user: \"1000:1000\"\n    read_only: true\n    "
	missing := []string{"CIS-5.11", "CIS-5.12", "CIS-5.29"}

	for limits, want := range map[string][]string{
		"mem_limit: null\n    cpus: ~\n    pids_limit:":             missing,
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

func TestCompose_APISocket(t *testing.T) {
	findings := analyzeCompose(
		t,
		hardenedService+"    use_api_socket: true\n",
	)
	require.Len(t, findings, 1, describe(findings))
	assert.Equal(t, "CIS-5.32", findings[0].RuleID)
	assert.Equal(t, finding.SeverityCritical, findings[0].Severity)
	assert.Equal(t, 9, findings[0].Location.Line)

	findings = analyzeCompose(
		t,
		hardenedService+"    use_api_socket: false\n",
	)
	assert.Empty(t, findings, describe(findings))
}

func TestCompose_InitContainers(t *testing.T) {
	const step = "    pre_start:\n      - command: migrate\n        "

	for setting, want := range map[string][]string{
		"image: busybox:1.37":                      nil,
		"user: root":                               {"CIS-4.1"},
		"environment: {DB_PASSWORD: hunter2}":      {"CIS-4.10"},
		"security_opt: ['apparmor:unconfined']":    {"CIS-5.2"},
		"cap_add: [SYS_ADMIN]":                     {"CIS-5.4"},
		"privileged: true":                         {"CIS-5.5"},
		"volumes: ['/etc:/host-etc']":              {"CIS-5.6"},
		"network_mode: host":                       {"CIS-5.10"},
		"mem_limit: 0":                             {"CIS-5.11"},
		"read_only: false":                         {"CIS-5.13"},
		"volumes: ['/run/docker.sock:/d.sock:ro']": {"CIS-5.32"},
	} {
		findings := analyzeCompose(t, hardenedService+step+setting+"\n")
		var ruleIDs []string
		for _, f := range findings {
			ruleIDs = append(ruleIDs, f.RuleID)
			assert.Contains(t, f.Title, "Init container 1 of service 'web'")
		}
		assert.Equal(t, want, ruleIDs, setting)
	}
}

func TestCompose_InheritedSettings(t *testing.T) {
	const steps = "    pre_start: [{command: migrate}, {command: warm-up}]\n"

	for setting, ruleID := range map[string]string{
		"environment: {DB_PASSWORD: hunter2}":  "CIS-4.10",
		"security_opt: ['seccomp:unconfined']": "CIS-5.22",
		"cap_add: [SYS_ADMIN]":                 "CIS-5.4",
		"privileged: true":                     "CIS-5.5",
		"volumes: ['/etc:/host-etc']":          "CIS-5.6",
		"network_mode: host":                   "CIS-5.10",
		"pid: host":                            "CIS-5.16",
		"use_api_socket: true":                 "CIS-5.32",
		"ports: ['80:8080']":                   "DS-COMPOSE-PRIVPORT",
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"    "+setting+"\n"+steps,
		)
		if assert.Len(t, findings, 1, setting) {
			assert.Equal(t, ruleID, findings[0].RuleID, setting)
			assert.Contains(t, findings[0].Title, "Service 'web'", setting)
			assert.Equal(t, 9, findings[0].Location.Line, setting)
		}
	}

	findings := analyzeCompose(
		t,
		strings.Replace(hardenedService, "1000:1000", "root", 1)+steps,
	)
	require.Len(t, findings, 1, describe(findings))
	assert.Equal(
		t,
		"Service 'web' explicitly runs as root",
		findings[0].Title,
	)
}

func TestCompose_InheritedProtection(t *testing.T) {
	const (
		service  = "services:\n  web:\n    image: nginx:1.27\n"
		steps    = "    pre_start:\n      - command: migrate\n"
		limited  = "    mem_limit: 128m\n    cpus: 1\n    pids_limit: 100\n"
		deployed = "    deploy: {resources: {limits: " +
			"{memory: 128m, cpus: '1', pids: 100}}}\n"
		step = "Init container 1 of service 'web'"
	)
	noLimits := []string{
		step + " has no memory limit",
		step + " has no CPU limit",
		step + " has no PIDs limit",
	}
	nothing := slices.Concat(noLimits, []string{
		step + " does not specify user",
		step + " does not use read-only root filesystem",
	})

	for file, want := range map[string][]string{
		hardenedService: nil,
		service:         nothing,
		strings.Replace(hardenedService, limited, deployed, 1): noLimits,
	} {
		var titles []string
		for _, f := range analyzeCompose(t, file+steps) {
			if strings.HasPrefix(f.Title, step) {
				titles = append(titles, f.Title)
			}
		}
		assert.Equal(t, want, titles, file)
	}
}

func TestCompose_MemoryGrowth(t *testing.T) {
	const (
		many      = 300
		tolerance = 1.5
	)
	allocated := func(content string) float64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		analyzeCompose(t, content)
		runtime.ReadMemStats(&after)
		return float64(after.TotalAlloc - before.TotalAlloc)
	}

	for name, file := range map[string]func(settings, steps int) string{
		"settings of the service": func(settings, steps int) string {
			return hardenedService + numbered("    x-%d: a\n", settings) +
				"    pre_start:\n" +
				strings.Repeat("      - command: load\n", steps)
		},
		"secrets of the service": func(settings, steps int) string {
			return withEnvironment("MODE: fast") +
				numbered("      K%d_PASSWORD: hunter2\n", settings) +
				"    pre_start:\n" +
				strings.Repeat("      - command: load\n", steps)
		},
		"settings of a shared step": func(settings, steps int) string {
			return "x-step: &step\n  command: load\n" +
				numbered("  x-%d: a\n", settings) + hardenedService +
				"    pre_start:\n" +
				strings.Repeat("      - *step\n", steps)
		},
		"settings below merge keys": func(settings, levels int) string {
			return hardenedService + "    <<: " +
				strings.Repeat("{<<: ", levels) +
				"{" + numbered("x-%d: a, ", settings) + "}" +
				strings.Repeat("}", levels) + "\n"
		},
	} {
		apart := allocated(file(many, 0)) + allocated(file(0, many))
		together := allocated(file(many, many))
		assert.Less(t, together, tolerance*apart, name)
	}
}

func TestCompose_TimeGrowth(t *testing.T) {
	const (
		many      = 10_000
		attempts  = 3
		tolerance = 8
	)
	fastest := func(settings, steps int) time.Duration {
		file := strings.Replace(
			hardenedService,
			"  web:\n",
			"  web:\n"+numbered("    x-%d: a\n", settings),
			1,
		) + "    pre_start:\n" +
			strings.Repeat("      - command: load\n", steps)

		var durations []time.Duration
		for range attempts {
			start := time.Now()
			assert.Empty(t, analyzeCompose(t, file))
			durations = append(durations, time.Since(start))
		}
		return slices.Min(durations)
	}

	apart := fastest(many, 0) + fastest(0, many)
	assert.Less(t, fastest(many, many), tolerance*apart)
}

func TestCompose_Hooks(t *testing.T) {
	const clean = "no findings"

	for hook, declaration := range map[string]string{
		"post_start hook 2 of service 'web'": "post_start: " +
			"[{command: x}, {command: load, SETTING}]",
		"pre_stop hook 1 of service 'web'": "pre_stop: " +
			"[{command: save, SETTING}]",
		"watch hook 2 of service 'web'": "develop: {watch: [" +
			"{path: src, action: rebuild}, " +
			"{path: conf, action: sync+exec, target: /etc/app, " +
			"exec: {command: reload, SETTING}}]}",
	} {
		privileged := "[HIGH] CIS-5.23 " + hook +
			" runs in privileged mode (line 9)"
		root := "[MEDIUM] CIS-5.24 " + hook +
			" explicitly runs as root (line 9)"
		secret := "[HIGH] CIS-4.10 " + hook + " has sensitive variable " +
			"'DB_PASSWORD' with hardcoded value (line 9)"

		for setting, want := range map[string]string{
			"privileged: true":                    privileged,
			"user: root":                          root,
			"user: '0:0'":                         root,
			"environment: {DB_PASSWORD: hunter2}": secret,
			"environment: [DB_PASSWORD=hunter2]":  secret,

			"privileged: false":    clean,
			"user: app":            clean,
			"user: ''":             clean,
			"environment: {A: b}":  clean,
			"working_dir: /srv/db": clean,
		} {
			file := hardenedService + "    " +
				strings.Replace(declaration, "SETTING", setting, 1) + "\n"
			assert.Equal(t, want, describe(analyzeCompose(t, file)), file)
		}
	}
}

func TestCompose_WatchSections(t *testing.T) {
	const (
		current = "    develop: {watch: [{path: new, action: sync+exec, " +
			"target: /new, exec: {command: reload, user: root}}]}\n"
		former = "    x-develop: {watch: [{path: old, action: sync+exec, " +
			"target: /old, exec: {command: reload, privileged: true}}]}\n"
		sameForBoth = "    x-develop: &watch {watch: [{path: any, " +
			"action: sync+exec, target: /any, " +
			"exec: {command: reload, user: root}}]}\n" +
			"    develop: *watch\n"

		runsAsRoot = "[MEDIUM] CIS-5.24 watch hook %d of service 'web' " +
			"explicitly runs as root (line %d)"
		isPrivileged = "[HIGH] CIS-5.23 watch hook %d of service 'web' " +
			"runs in privileged mode (line %d)"
	)

	for sections, want := range map[string]string{
		current:                   fmt.Sprintf(runsAsRoot, 1, 9),
		former:                    fmt.Sprintf(isPrivileged, 1, 9),
		"    develop:\n" + former: fmt.Sprintf(isPrivileged, 1, 10),
		sameForBoth:               fmt.Sprintf(runsAsRoot, 1, 9),
		current + former: fmt.Sprintf(isPrivileged, 1, 10) + "\n" +
			fmt.Sprintf(runsAsRoot, 2, 9),
	} {
		findings := analyzeCompose(t, hardenedService+sections)
		assert.Equal(t, want, describe(findings), sections)
	}
}

func TestCompose_WatchActions(t *testing.T) {
	const (
		file = hardenedService + "    develop: {watch: [{path: src, " +
			"action: '%s', target: /src, exec: {command: reload, " +
			"privileged: true, user: root, " +
			"environment: {DB_PASSWORD: hunter2}}}]}\n"
		secret = "[HIGH] CIS-4.10 watch hook 1 of service 'web' has " +
			"sensitive variable 'DB_PASSWORD' with hardcoded value (line 9)"
		all = "[HIGH] CIS-5.23 watch hook 1 of service 'web' " +
			"runs in privileged mode (line 9)\n" +
			"[MEDIUM] CIS-5.24 watch hook 1 of service 'web' " +
			"explicitly runs as root (line 9)\n" + secret
	)

	for action, want := range map[string]string{
		"sync+exec":            all,
		"${ACTION}":            all,
		"${ACTION:-sync+exec}": all,
		"sync":                 secret,
		"rebuild":              secret,
		"restart":              secret,
		"sync+restart":         secret,
		"${ACTION:-rebuild}":   secret,
		"":                     secret,
	} {
		findings := analyzeCompose(t, fmt.Sprintf(file, action))
		assert.Equal(t, want, describe(findings), action)
	}
}

func TestCompose_Locations(t *testing.T) {
	const settings = `    privileged: true
    cap_add:
      - CHOWN
      - SYS_ADMIN
    volumes:
      - ./html:/html
      - /etc:/host-etc
      - /run/docker.sock:/docker.sock
    environment:
      MODE: fast
      DB_PASSWORD: hunter2
    ports:
      - "8080:8080"
      - "80:8080"
    post_start:
      - command: ./setup.sh
        privileged: yes
        user: "0"
        environment:
          - MODE=fast
          - API_TOKEN=hunter2
`
	file := strings.Replace(hardenedService, `"1000:1000"`, "root", 1) +
		settings

	assert.Equal(t, []string{
		"CIS-5.5 privileged: true",
		"CIS-5.4 - SYS_ADMIN",
		"CIS-5.6 - /etc:/host-etc",
		"CIS-5.32 - /run/docker.sock:/docker.sock",
		"CIS-4.10 DB_PASSWORD: hunter2",
		`DS-COMPOSE-PRIVPORT - "80:8080"`,
		"CIS-4.1 user: root",
		"CIS-5.23 privileged: yes",
		`CIS-5.24 user: "0"`,
		"CIS-4.10 - API_TOKEN=hunter2",
	}, locate(file, analyzeCompose(t, file)))
}

func TestCompose_MissingSettingLocations(t *testing.T) {
	const file = `services:
  web:
    image: nginx:1.27
    pre_start:
      - command: migrate
`
	var want []string
	for _, start := range []string{"image: nginx:1.27", "- command: migrate"} {
		for _, ruleID := range []string{
			"CIS-5.11", "CIS-5.12", "CIS-5.29", "CIS-4.1", "CIS-5.13",
		} {
			want = append(want, ruleID+" "+start)
		}
	}
	assert.Equal(t, want, locate(file, analyzeCompose(t, file)))
}

func TestCompose_Jobs(t *testing.T) {
	job := strings.Replace(
		hardenedService,
		"services:\n  web:",
		"jobs:\n  backup:",
		1,
	) + "    triggers: {schedule: ['0 3 * * *']}\n"

	findings := analyzeCompose(t, job)
	assert.Empty(t, findings, describe(findings))

	findings = analyzeCompose(t, job+"    privileged: true\n"+hardenedService)
	require.Len(t, findings, 1, describe(findings))
	assert.Equal(
		t,
		"Job 'backup' runs in privileged mode",
		findings[0].Title,
	)
}

func TestCompose_Providers(t *testing.T) {
	const provider = "provider: {type: awesomecloud}\n    "
	missing := []string{
		"CIS-5.11", "CIS-5.12", "CIS-5.29", "CIS-4.1", "CIS-5.13",
	}

	for service, want := range map[string][]string{
		provider:                               nil,
		provider + "environment: {MODE: fast}": nil,
		provider + "environment: {DB_PASSWORD: hunter2}":     {"CIS-4.10"},
		provider + "privileged: true":                        {"CIS-5.5"},
		provider + "volumes: ['/run/docker.sock:/d.sock']":   {"CIS-5.32"},
		provider + "user: root":                              {"CIS-4.1"},
		provider + "user: ''":                                nil,
		provider + "pre_stop: [{command: save, user: root}]": {"CIS-5.24"},
		provider + "pre_start: [{command: load}]":            nil,
		provider + "pre_start: [{command: load, pid: host}]": {"CIS-5.16"},
		provider + "pre_start: [{image: busybox:1.37}]":      missing,
		provider + "image: ''":                               nil,
		provider + "image: mysql:8":                          missing,
		provider + "image: ${MYSQL_IMAGE}":                   missing,
		provider + "build: ./database":                       missing,
		provider + "build: {context: ./database}":            missing,
		provider + "extends: web":                            missing,
		"provider: !override {type: awesomecloud}":           nil,
		"provider: !reset {type: awesomecloud}":              missing,
		"provider: !reset null":                              missing,
		"provider: null":                                     missing,
		"provider: {}":                                       missing,
	} {
		findings := analyzeCompose(
			t,
			hardenedService+"  database:\n    "+service+"\n",
		)
		var ruleIDs []string
		for _, f := range findings {
			ruleIDs = append(ruleIDs, f.RuleID)
			assert.Contains(t, f.Title, "'database'", service)
		}
		assert.Equal(t, want, ruleIDs, service)
	}
}

func TestCompose_ExtendedProviders(t *testing.T) {
	for _, image := range []string{"", "    image: mysql:8\n"} {
		findings := analyzeCompose(
			t,
			"services:\n  database:\n"+
				"    provider: {type: awesomecloud}\n"+image+
				"    volumes: ['/run/docker.sock:/docker.sock']\n"+
				"    pre_start: [{command: load, privileged: true}]\n"+
				"  database-local:\n    extends: database\n"+
				"    provider: !reset null\n    image: mysql:8\n",
		)

		var titles []string
		for _, f := range findings.BySeverity(finding.SeverityCritical) {
			titles = append(titles, f.Title)
		}
		assert.Equal(t, []string{
			"Service 'database' mounts container runtime socket: " +
				"/run/docker.sock",
			"Init container 1 of service 'database' runs in privileged mode",
		}, titles, image)
	}
}

func TestCompose_RemovedSettings(t *testing.T) {
	for _, setting := range []string{
		"privileged: !reset true",
		"volumes: !reset ['/etc:/host-etc']",
		"cap_add: [!reset SYS_ADMIN]",
		"pre_start: [!reset {command: migrate, user: root}]",
	} {
		findings := analyzeCompose(t, hardenedService+"    "+setting+"\n")
		assert.Empty(t, findings, setting)
	}

	for _, user := range []string{
		"!reset null", "!reset root", "null", "~", "",
	} {
		findings := analyzeCompose(
			t,
			strings.Replace(hardenedService, `"1000:1000"`, user, 1),
		)
		if assert.Len(t, findings, 1, user) {
			assert.Equal(
				t,
				"Service 'web' does not specify user",
				findings[0].Title,
				user,
			)
		}
	}
}

func TestCompose_ResetWithinOverride(t *testing.T) {
	const privileged = "    privileged: !reset true\n"
	tagged := func(key string) string {
		return strings.Replace(hardenedService, key, key+" !override", 1)
	}

	for file, ruleID := range map[string]string{
		tagged("web:") + privileged:      "CIS-5.5",
		tagged("services:") + privileged: "CIS-5.5",
		tagged("web:") + "    volumes:\n" +
			"      - !reset /run/docker.sock:/docker.sock\n": "CIS-5.32",
		hardenedService + "    volumes: !override " +
			"[!reset '/run/docker.sock:/docker.sock']\n": "CIS-5.32",
		hardenedService + "    cap_add: !override " +
			"[!reset SYS_ADMIN]\n": "CIS-5.4",
		hardenedService + "    environment: !override " +
			"{DB_PASSWORD: !reset hunter2}\n": "CIS-4.10",
		hardenedService + "    pre_start: " +
			"[!override {command: load, privileged: !reset true}]\n": "CIS-5.5",
	} {
		findings := analyzeCompose(t, file)
		if assert.Len(t, findings, 1, "%s\n%s", file, describe(findings)) {
			assert.Equal(t, ruleID, findings[0].RuleID, file)
		}
	}
}

func TestCompose_RemovedSecrets(t *testing.T) {
	const (
		secret  = "{environment: {DB_PASSWORD: hunter2}}\n"
		step    = "{command: load, environment: {DB_PASSWORD: hunter2}}]\n"
		watched = "{command: load, environment: {DB_PASSWORD: hunter2}}}]}\n"
		shared  = "x-db: &db {DB_PASSWORD: hunter2}\n"
	)

	for subject, files := range map[string][]string{
		"Service 'web'": {
			withEnvironment("DB_PASSWORD: !reset hunter2"),
			withEnvironment("DB_PASSWORD: !reset hunter2") +
				"    pre_start: [{command: load}, {command: save}]\n",
			withEnvironment("- !reset DB_PASSWORD=hunter2"),
			hardenedService + "    environment: !reset [DB_PASSWORD=hunter2]\n",
			"services:\n  web: !reset " + secret,
			"services: !reset\n  web: " + secret,
			shared + "services:\n  web: !reset {environment: *db}\n",
			shared + hardenedService + "    environment: *db\n" +
				"  api: !reset {environment: *db}\n",
		},
		"Init container 1 of service 'web'": {
			hardenedService + "    pre_start: !reset [" + step,
			hardenedService + "    pre_start: [!reset " + step,
			hardenedService + "    pre_start: [!reset {command: x}, " + step,
		},
		"post_start hook 1 of service 'web'": {
			hardenedService + "    post_start: !reset [" + step,
		},
		"watch hook 1 of service 'web'": {
			hardenedService + "    develop: {watch: [!reset {exec: " + watched,
			hardenedService + "    x-develop: !reset {watch: [{exec: " + watched,
		},
		"Job 'load'": {"jobs:\n  load: !reset " + secret},
	} {
		for _, file := range files {
			findings := analyzeCompose(t, file)
			if assert.Len(t, findings, 1, file) {
				assert.Equal(
					t,
					subject+" has sensitive variable 'DB_PASSWORD' "+
						"with hardcoded value",
					findings[0].Title,
					file,
				)
			}
		}
	}

	for _, value := range []string{"null", "~", "''", "[]", "$DB_PASSWORD"} {
		findings := analyzeCompose(
			t,
			withEnvironment("DB_PASSWORD: !reset "+value),
		)
		assert.Empty(t, findings, value)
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
		web + "jobs:\n  backup:\n" +
			"    extends: {file: jobs.yml, service: dump}\n": {"jobs.yml"},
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
			assert.Contains(t, advice, parser.MergeAdvice)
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

func TestCompose_RemovedServices(t *testing.T) {
	for _, content := range []string{
		"services:\n  web: !reset null\n",
		"services: {web: !reset {privileged: true}}\n",
		"jobs:\n  backup: !reset null\n",
		"services:\n  api: !reset null\n" +
			strings.TrimPrefix(hardenedService, "services:\n"),
	} {
		findings := analyzeCompose(t, content)
		assert.Empty(t, findings, "%s\n%s", content, describe(findings))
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
