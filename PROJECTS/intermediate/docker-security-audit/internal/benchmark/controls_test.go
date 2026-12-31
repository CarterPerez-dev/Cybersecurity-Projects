/*
©AngelaMos | 2026
controls_test.go

Tests: the control registry against the published CIS Docker Benchmark
v1.6.0 list

A wrong number sends the reader of a compliance report to the wrong
control, so the numbers, levels, and scoring are compared with the
published list instead of with the registry itself. titlesByNumber has all
of Sections 2, 5, and 7, a few numbers of 3 and 4, and none of 1 and 6, so
a wrong number among the others can go unnoticed.

The advice has to work with Docker as it is now. testdata/docker-29.txt has
the options of its commands, so a remediation with a command or an option
that is gone or misspelled fails here and not on the reader's machine.

Tests:
  TestControls_NumbersMatchCISv160 - each number in titlesByNumber names its
v1.6.0 control
  TestControls_SectionSizesMatchCISv160 - the number of controls per section
  TestControls_LevelsMatchCISv160 - exactly the Level 2 controls are Level 2
  TestControls_ScoringMatchesCISv160 - exactly the manual controls are not
scored
  TestControls_AreComplete - every control has text, a fix, and a reference,
and the controls it points to exist
  TestControls_CommandsExistInDocker29 - commands and options in remediations
  TestControls_AdviceFitsDocker29 - defaults and features that Docker has
changed since the benchmark was written
  TestControls_ContentTrustIsReplaced - control 4.5 says what to do instead
  TestControls_LinksUseCurrentDockerPages - no paths of the old Docker docs

Connects to:
  controls.go - registry under test
*/

package benchmark

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const (
	docsSite         = "https://docs.docker.com"
	longestCommand   = 3
	endOfPhraseMarks = ".,:;'"
)

var (
	retiredPages = []string{
		"/config/", "/develop/", "/docker-hub/official_images/",
		"/engine/reference/", "/engine/scan/", "/engine/security/security/",
		"/network/", "/storage/",
	}
	otherTools  = []string{"ADD", "RUN", "apt", "cosign", "curl"}
	notACommand = regexp.MustCompile(
		`docker group|-w \S+ -k docker|[ =]'[^']*'`,
	)
	otherControl = regexp.MustCompile(`control (\d+(?:\.\d+)+)`)
)

var titlesByNumber = map[string]string{
	"2.1":  "Docker daemon as a non-root user",
	"2.2":  "network traffic is restricted between containers",
	"2.3":  "logging level is set to 'info'",
	"2.4":  "allowed to make changes to iptables",
	"2.5":  "insecure registries are not used",
	"2.6":  "aufs storage driver is not used",
	"2.7":  "TLS authentication for Docker daemon",
	"2.8":  "default ulimit is configured appropriately",
	"2.9":  "Enable user namespace support",
	"2.10": "default cgroup usage has been confirmed",
	"2.11": "base device size is not changed",
	"2.12": "authorization for Docker client commands",
	"2.13": "centralized and remote logging",
	"2.14": "restricted from acquiring new privileges",
	"2.15": "live restore is enabled",
	"2.16": "Userland Proxy is Disabled",
	"2.17": "daemon-wide custom seccomp profile",
	"2.18": "experimental features are not implemented",

	"3.21": "/etc/sysconfig/docker file permissions",
	"3.22": "/etc/sysconfig/docker file ownership",

	"4.1":  "user for the container has been created",
	"4.6":  "HEALTHCHECK instructions have been added",
	"4.9":  "COPY is used instead of ADD",
	"4.10": "secrets are not stored in Dockerfiles",
	"4.12": "all signed artifacts are validated",

	"5.1":  "swarm mode is not Enabled",
	"5.2":  "an AppArmor Profile is enabled",
	"5.3":  "SELinux security options are set",
	"5.4":  "Linux kernel capabilities are restricted",
	"5.5":  "privileged containers are not used",
	"5.6":  "sensitive host system directories are not mounted",
	"5.7":  "sshd is not run within containers",
	"5.8":  "privileged ports are not mapped",
	"5.9":  "only needed ports are open",
	"5.10": "host's network namespace is not shared",
	"5.11": "memory usage for containers is limited",
	"5.12": "CPU priority is set appropriately",
	"5.13": "root filesystem is mounted as read only",
	"5.14": "bound to a specific host interface",
	"5.15": "'on-failure' container restart policy",
	"5.16": "host's process namespace is not shared",
	"5.17": "host's IPC namespace is not shared",
	"5.18": "host devices are not directly exposed",
	"5.19": "default ulimit is overwritten at runtime",
	"5.20": "mount propagation mode is not set to shared",
	"5.21": "host's UTS namespace is not shared",
	"5.22": "default seccomp profile is not Disabled",
	"5.23": "exec commands are not used with the privileged option",
	"5.24": "exec commands are not used with the user=root option",
	"5.25": "cgroup usage is confirmed",
	"5.26": "restricted from acquiring additional privileges",
	"5.27": "container health is checked at runtime",
	"5.28": "latest version of their image",
	"5.29": "PIDs cgroup limit is used",
	"5.30": "default bridge 'docker0' is not used",
	"5.31": "host's user namespaces are not shared",
	"5.32": "Docker socket is not mounted inside any containers",

	"7.1": "minimum number of manager nodes",
	"7.2": "swarm services are bound to a specific host interface",
	"7.3": "swarm overlay networks are encrypted",
	"7.4": "secret management commands are used",
	"7.5": "swarm manager is run in auto-lock mode",
	"7.6": "auto-lock key is rotated periodically",
	"7.7": "node certificates are rotated",
	"7.8": "CA certificates are rotated",
	"7.9": "management plane traffic is separated",
}

var controlsPerSection = map[string]int{
	"1": 20, "2": 18, "3": 24, "4": 12, "5": 32, "6": 2, "7": 9,
}

var levelTwoControls = []string{
	"1.1.7", "1.1.8", "1.1.9", "1.1.10", "1.1.11", "1.1.12", "1.1.13",
	"1.1.14", "1.1.15", "1.1.16", "1.1.17", "1.1.18",
	"2.9", "2.10", "2.11", "2.12", "2.13", "2.17",
	"3.17", "3.18", "3.19", "3.20", "3.21", "3.22",
	"4.5", "4.8", "4.11",
	"5.3", "5.23", "5.24", "5.30",
}

var manualControls = []string{
	"1.2.1", "1.2.2",
	"2.1", "2.8", "2.17",
	"4.2", "4.3", "4.4", "4.7", "4.8", "4.9", "4.10", "4.11", "4.12",
	"5.9", "5.18", "5.19", "5.24", "5.28", "5.30",
	"6.1", "6.2",
	"7.4", "7.6", "7.7", "7.8", "7.9",
}

func TestControls_NumbersMatchCISv160(t *testing.T) {
	for number, title := range titlesByNumber {
		control, found := Get(number)
		if assert.True(t, found, "control %s is missing", number) {
			assert.Contains(t, control.Title, title, "control %s", number)
		}
	}
}

func TestControls_SectionSizesMatchCISv160(t *testing.T) {
	sizes := make(map[string]int)
	for _, control := range All() {
		section, _, _ := strings.Cut(control.ID, ".")
		sizes[section]++
	}
	assert.Equal(t, controlsPerSection, sizes)
}

func TestControls_LevelsMatchCISv160(t *testing.T) {
	for _, control := range All() {
		want := 1
		if slices.Contains(levelTwoControls, control.ID) {
			want = 2
		}
		assert.Equal(t, want, control.Level, "level of %s", control.ID)
	}
}

func TestControls_ScoringMatchesCISv160(t *testing.T) {
	for _, control := range All() {
		assert.Equal(
			t,
			!slices.Contains(manualControls, control.ID),
			control.Scored,
			"scoring of %s",
			control.ID,
		)
	}
}

func TestControls_AreComplete(t *testing.T) {
	controls := All()
	require.NotEmpty(t, controls)

	for _, control := range controls {
		assert.NotEmpty(t, control.Section, control.ID)
		assert.NotEmpty(t, control.Description, control.ID)
		assert.NotEmpty(t, control.Remediation, control.ID)
		assert.NotEmpty(t, control.References, control.ID)

		pointers := otherControl.FindAllStringSubmatch(
			control.Remediation,
			-1,
		)
		for _, pointer := range pointers {
			_, exists := Get(pointer[1])
			assert.True(t, exists, "%s: %s", control.ID, pointer[0])
		}
	}
}

func readOptions(t *testing.T) map[string][]string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "docker-29.txt"))
	require.NoError(t, err)

	options := make(map[string][]string)
	for line := range strings.Lines(string(content)) {
		command, list, _ := strings.Cut(line, ":")
		if strings.HasPrefix(command, "docker") {
			options[command] = strings.Fields(list)
		}
	}
	return options
}

func commandAt(options map[string][]string, words []string) string {
	for length := min(len(words), longestCommand); length > 0; length-- {
		command := strings.Join(words[:length], " ")
		command = strings.TrimRight(command, endOfPhraseMarks)
		if _, isCommand := options[command]; isCommand {
			return command
		}
	}
	return ""
}

func TestControls_CommandsExistInDocker29(t *testing.T) {
	options := readOptions(t)
	var anyOption []string
	for _, list := range options {
		anyOption = append(anyOption, list...)
	}

	for _, control := range All() {
		advice := notACommand.ReplaceAllString(control.Remediation, "")
		words := strings.Fields(advice)
		allowed := anyOption

		for i, word := range words {
			name := strings.Trim(word, endOfPhraseMarks)
			option, _, _ := strings.Cut(name, "=")

			switch {
			case word == "docker", word == "dockerd":
				command := commandAt(options, words[i:])
				allowed = options[command]
				assert.NotEmpty(
					t,
					command,
					"%s: no such command: %s",
					control.ID,
					strings.Join(words[i:], " "),
				)
			case slices.Contains(otherTools, name):
				allowed = nil
			case strings.HasPrefix(option, "-") && allowed != nil:
				assert.Contains(t, allowed, option, control.ID)
			}
			if strings.HasSuffix(word, ".") {
				allowed = anyOption
			}
		}
	}
}

func TestControls_AdviceFitsDocker29(t *testing.T) {
	for id, want := range map[string]struct{ says, avoids string }{
		"1.1.1":  {says: "/var/lib/containerd"},
		"1.1.5":  {says: "-w /var/lib/containerd"},
		"1.1.15": {says: "Docker 29.6 and newer require containerd 2"},
		"1.1.16": {says: "Docker 29.6 and newer require containerd 2"},
		"2.2":    {says: "docker network create", avoids: "links"},
		"2.6":    {says: "Docker Engine 24 removed it"},
		"2.8":    {says: "With containerd 2", avoids: "nproc="},
		"2.9":    {says: "containerd image store does not support"},
		"2.10":   {says: "--cgroup-parent", avoids: "native.cgroupdriver"},
		"2.11":   {says: "Docker Engine 25 removed"},
		"4.4":    {says: "Docker Scout", avoids: "Docker Scan"},
		"4.6":    {says: "does not restart", avoids: "automatically"},
		"5.3":    {says: "selinux-enabled: true"},
		"5.4":    {avoids: "--cap-add=NET_BIND_SERVICE"},
		"5.8":    {avoids: "elevated privileges"},
		"5.22":   {says: "seccomp=builtin"},
		"5.25":   {says: "--cgroup-parent"},
		"5.27":   {avoids: "automatic"},
		"5.32":   {says: "--use-api-socket"},
		"7.9":    {says: "--data-path-addr"},
	} {
		control, _ := Get(id)
		advice := control.Description + " " + control.Remediation
		assert.Contains(t, advice, want.says, id)
		if want.avoids != "" {
			assert.NotContains(t, advice, want.avoids, id)
		}
	}
}

func TestControls_ContentTrustIsReplaced(t *testing.T) {
	control, _ := Get("4.5")
	assert.Contains(t, control.Description, "December 8, 2026")
	assert.Equal(t, finding.SeverityInfo, control.Severity)

	for _, text := range []string{
		"Do not set DOCKER_CONTENT_TRUST", "@sha256:", "control 4.12",
	} {
		assert.Contains(t, control.Remediation, text)
	}
	for _, text := range []string{"DOCKER_CONTENT_TRUST=", "docker trust"} {
		assert.NotContains(t, control.Remediation, text)
	}

	signatures, _ := Get("4.12")
	assert.Contains(t, signatures.Remediation, "cosign verify")
}

func TestControls_LinksUseCurrentDockerPages(t *testing.T) {
	for _, control := range All() {
		for _, link := range control.References {
			page, isDocker := strings.CutPrefix(link, docsSite)
			isRetired := isDocker && slices.ContainsFunc(
				retiredPages,
				func(path string) bool { return strings.HasPrefix(page, path) },
			)
			assert.False(t, isRetired, "%s: %s", control.ID, link)
		}
	}
}
