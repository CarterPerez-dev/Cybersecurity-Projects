/*
©AngelaMos | 2026
controls_test.go

Tests: the control registry against the published CIS Docker Benchmark
v1.6.0 list

A wrong number sends the reader of a compliance report to the wrong
control, so the numbers, titles, levels, and scoring are compared with the
published list instead of with the registry itself. titlesByNumber has all
117 of them. A few titles are spelled like the others here: "restrictive"
and "Docker files" stand for "restrictively" and "Dockerfiles".

The advice has to work with Docker as it is now. testdata/docker-29.txt has
the options of its commands, so a description or a remediation with a command
or an option that is gone or misspelled fails here and not on the reader's
machine. The commands of other tools are not looked up.

Tests:
  TestControls_NumbersMatchCISv160 - every number has the title of v1.6.0,
and none is missing or made up
  TestControls_LevelsMatchCISv160 - exactly the Level 2 controls are Level 2
  TestControls_ScoringMatchesCISv160 - exactly the manual controls are not
scored
  TestControls_AreComplete - every control has text, a fix, and a reference,
and the controls it points to exist
  TestControls_CommandsExistInDocker29 - every docker and dockerd command
with its options, in all that benchmark show prints
  TestControls_AdviceFitsDocker29 - defaults and features that Docker has
changed since the benchmark was written
  TestControls_ContentTrustIsReplaced - control 4.5 says what to do instead
  TestControls_LinksUseCurrentDockerPages - no paths of the old Docker docs

Connects to:
  controls.go - registry under test
*/

package benchmark

import (
	"maps"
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
	"1.1.1":  "Ensure a separate partition for containers has been created",
	"1.1.2":  "Ensure only trusted users are allowed to control Docker daemon",
	"1.1.3":  "Ensure auditing is configured for the Docker daemon",
	"1.1.4":  "Ensure auditing is configured for Docker files and directories - /run/containerd",
	"1.1.5":  "Ensure auditing is configured for Docker files and directories - /var/lib/docker",
	"1.1.6":  "Ensure auditing is configured for Docker files and directories - /etc/docker",
	"1.1.7":  "Ensure auditing is configured for Docker files and directories - docker.service",
	"1.1.8":  "Ensure auditing is configured for Docker files and directories - containerd.sock",
	"1.1.9":  "Ensure auditing is configured for Docker files and directories - docker.socket",
	"1.1.10": "Ensure auditing is configured for Docker files and directories - /etc/default/docker",
	"1.1.11": "Ensure auditing is configured for Docker files and directories - /etc/docker/daemon.json",
	"1.1.12": "Ensure auditing is configured for Docker files and directories - /etc/containerd/config.toml",
	"1.1.13": "Ensure auditing is configured for Docker files and directories - /etc/sysconfig/docker",
	"1.1.14": "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd",
	"1.1.15": "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim",
	"1.1.16": "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim-runc-v1",
	"1.1.17": "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim-runc-v2",
	"1.1.18": "Ensure auditing is configured for Docker files and directories - /usr/bin/runc",
	"1.2.1":  "Ensure the container host has been hardened",
	"1.2.2":  "Ensure that the version of Docker is up to date",

	"2.1":  "Run the Docker daemon as a non-root user, if possible",
	"2.2":  "Ensure network traffic is restricted between containers on the default bridge",
	"2.3":  "Ensure the logging level is set to 'info'",
	"2.4":  "Ensure Docker is allowed to make changes to iptables",
	"2.5":  "Ensure insecure registries are not used",
	"2.6":  "Ensure aufs storage driver is not used",
	"2.7":  "Ensure TLS authentication for Docker daemon is configured",
	"2.8":  "Ensure the default ulimit is configured appropriately",
	"2.9":  "Enable user namespace support",
	"2.10": "Ensure the default cgroup usage has been confirmed",
	"2.11": "Ensure base device size is not changed until needed",
	"2.12": "Ensure that authorization for Docker client commands is enabled",
	"2.13": "Ensure centralized and remote logging is configured",
	"2.14": "Ensure containers are restricted from acquiring new privileges",
	"2.15": "Ensure live restore is enabled",
	"2.16": "Ensure Userland Proxy is Disabled",
	"2.17": "Ensure that a daemon-wide custom seccomp profile is applied if appropriate",
	"2.18": "Ensure that experimental features are not implemented in production",

	"3.1":  "Ensure that the docker.service file ownership is set to root:root",
	"3.2":  "Ensure that docker.service file permissions are appropriately set",
	"3.3":  "Ensure that docker.socket file ownership is set to root:root",
	"3.4":  "Ensure that docker.socket file permissions are set to 644 or more restrictive",
	"3.5":  "Ensure that the /etc/docker directory ownership is set to root:root",
	"3.6":  "Ensure that /etc/docker directory permissions are set to 755 or more restrictive",
	"3.7":  "Ensure that registry certificate file ownership is set to root:root",
	"3.8":  "Ensure that registry certificate file permissions are set to 444 or more restrictive",
	"3.9":  "Ensure that TLS CA certificate file ownership is set to root:root",
	"3.10": "Ensure that TLS CA certificate file permissions are set to 444 or more restrictive",
	"3.11": "Ensure that Docker server certificate file ownership is set to root:root",
	"3.12": "Ensure that the Docker server certificate file permissions are set to 444 or more restrictive",
	"3.13": "Ensure that the Docker server certificate key file ownership is set to root:root",
	"3.14": "Ensure that the Docker server certificate key file permissions are set to 400",
	"3.15": "Ensure that the Docker socket file ownership is set to root:docker",
	"3.16": "Ensure that the Docker socket file permissions are set to 660 or more restrictive",
	"3.17": "Ensure that the daemon.json file ownership is set to root:root",
	"3.18": "Ensure that daemon.json file permissions are set to 644 or more restrictive",
	"3.19": "Ensure that the /etc/default/docker file ownership is set to root:root",
	"3.20": "Ensure that the /etc/default/docker file permissions are set to 644 or more restrictive",
	"3.21": "Ensure that the /etc/sysconfig/docker file permissions are set to 644 or more restrictive",
	"3.22": "Ensure that the /etc/sysconfig/docker file ownership is set to root:root",
	"3.23": "Ensure that the Containerd socket file ownership is set to root:root",
	"3.24": "Ensure that the Containerd socket file permissions are set to 660 or more restrictive",

	"4.1":  "Ensure that a user for the container has been created",
	"4.2":  "Ensure that containers use only trusted base images",
	"4.3":  "Ensure that unnecessary packages are not installed in the container",
	"4.4":  "Ensure images are scanned and rebuilt to include security patches",
	"4.5":  "Ensure Content trust for Docker is Enabled",
	"4.6":  "Ensure that HEALTHCHECK instructions have been added to container images",
	"4.7":  "Ensure update instructions are not used alone in Dockerfiles",
	"4.8":  "Ensure setuid and setgid permissions are removed",
	"4.9":  "Ensure that COPY is used instead of ADD in Dockerfiles",
	"4.10": "Ensure secrets are not stored in Dockerfiles",
	"4.11": "Ensure only verified packages are installed",
	"4.12": "Ensure all signed artifacts are validated",

	"5.1":  "Ensure swarm mode is not Enabled, if not needed",
	"5.2":  "Ensure that, if applicable, an AppArmor Profile is enabled",
	"5.3":  "Ensure that, if applicable, SELinux security options are set",
	"5.4":  "Ensure that Linux kernel capabilities are restricted within containers",
	"5.5":  "Ensure that privileged containers are not used",
	"5.6":  "Ensure sensitive host system directories are not mounted on containers",
	"5.7":  "Ensure sshd is not run within containers",
	"5.8":  "Ensure privileged ports are not mapped within containers",
	"5.9":  "Ensure that only needed ports are open on the container",
	"5.10": "Ensure that the host's network namespace is not shared",
	"5.11": "Ensure that the memory usage for containers is limited",
	"5.12": "Ensure that CPU priority is set appropriately on containers",
	"5.13": "Ensure that the container's root filesystem is mounted as read only",
	"5.14": "Ensure that incoming container traffic is bound to a specific host interface",
	"5.15": "Ensure that the 'on-failure' container restart policy is set to '5'",
	"5.16": "Ensure that the host's process namespace is not shared",
	"5.17": "Ensure that the host's IPC namespace is not shared",
	"5.18": "Ensure that host devices are not directly exposed to containers",
	"5.19": "Ensure that the default ulimit is overwritten at runtime if needed",
	"5.20": "Ensure mount propagation mode is not set to shared",
	"5.21": "Ensure that the host's UTS namespace is not shared",
	"5.22": "Ensure the default seccomp profile is not Disabled",
	"5.23": "Ensure that docker exec commands are not used with the privileged option",
	"5.24": "Ensure that docker exec commands are not used with the user=root option",
	"5.25": "Ensure that cgroup usage is confirmed",
	"5.26": "Ensure that the container is restricted from acquiring additional privileges",
	"5.27": "Ensure that container health is checked at runtime",
	"5.28": "Ensure that Docker commands always make use of the latest version of their image",
	"5.29": "Ensure that the PIDs cgroup limit is used",
	"5.30": "Ensure that Docker's default bridge 'docker0' is not used",
	"5.31": "Ensure that the host's user namespaces are not shared",
	"5.32": "Ensure that the Docker socket is not mounted inside any containers",

	"6.1": "Ensure that image sprawl is avoided",
	"6.2": "Ensure that container sprawl is avoided",

	"7.1": "Ensure that the minimum number of manager nodes have been created in a swarm",
	"7.2": "Ensure that swarm services are bound to a specific host interface",
	"7.3": "Ensure that all Docker swarm overlay networks are encrypted",
	"7.4": "Ensure that Docker's secret management commands are used for managing secrets in a swarm cluster",
	"7.5": "Ensure that swarm manager is run in auto-lock mode",
	"7.6": "Ensure that the swarm manager auto-lock key is rotated periodically",
	"7.7": "Ensure that node certificates are rotated as appropriate",
	"7.8": "Ensure that CA certificates are rotated as appropriate",
	"7.9": "Ensure that management plane traffic is separated from data plane traffic",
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
	registered := map[string]string{}
	for _, control := range All() {
		registered[control.ID] = control.Title
	}
	assert.Equal(t, titlesByNumber, registered)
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

func assertCommandsExist(
	t *testing.T,
	options map[string][]string,
	id, text string,
) {
	t.Helper()
	anyOption := slices.Concat(slices.Collect(maps.Values(options))...)
	words := strings.Fields(notACommand.ReplaceAllString(text, ""))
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
				id,
				strings.Join(words[i:], " "),
			)
		case slices.Contains(otherTools, name):
			allowed = nil
		case strings.HasPrefix(option, "-") && allowed != nil:
			assert.Contains(t, allowed, option, id)
		}
		if strings.HasSuffix(word, ".") {
			allowed = anyOption
		}
	}
}

func TestControls_CommandsExistInDocker29(t *testing.T) {
	options := readOptions(t)
	for _, control := range All() {
		assertCommandsExist(t, options, control.ID, control.Description)
		assertCommandsExist(t, options, control.ID, control.Remediation)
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
