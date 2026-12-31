/*
©AngelaMos | 2026
controls.go

CIS Docker Benchmark control registry with all Section 1-7 controls

Defines the Control struct and a global map populated at init time
across seven section registration functions. Controls are looked up
by ID from all analyzers and converted to finding.CISControl via
ToCISControl() for embedding in findings.

Numbers, titles, levels, and scoring are those of version 1.6.0. The
descriptions and remediations are for Docker 29, which no longer has
everything that version of the benchmark asks for.

The benchmark does not rate its controls, so Severity is docksec's own.
For a control that docksec checks it is the highest rating a finding can
get, and a --fail-on above it never fails for that control.

Key exports:
  Control - CIS control with ID, section, severity, remediation, and
references
  Register, Get - registry access by ID
  All - every control in the order of the numbers, 5.9 before 5.10
  Control.ToCISControl - converts to finding.CISControl

Connects to:
  finding.go - ToCISControl produces finding.CISControl embedded in
findings
  analyzer/container.go - fetches Section 5 controls by ID
  analyzer/daemon.go - fetches Section 2 controls by ID
  analyzer/dockerfile.go - fetches Section 4 controls by ID
  analyzer/image.go - fetches Section 4 controls by ID
  analyzer/compose.go - fetches Section 4 and 5 controls by ID
  main.go - listBenchmarkControls and showBenchmarkControl CLI commands
*/

package benchmark

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

type Control struct {
	ID          string
	Section     string
	Title       string
	Description string
	Remediation string
	Severity    finding.Severity
	Scored      bool
	Level       int
	References  []string
}

func (c Control) ToCISControl() *finding.CISControl {
	return &finding.CISControl{
		ID:          c.ID,
		Section:     c.Section,
		Title:       c.Title,
		Description: c.Description,
		Scored:      c.Scored,
		Level:       c.Level,
	}
}

var controlRegistry = make(map[string]Control)

func Register(c Control) {
	controlRegistry[c.ID] = c
}

func Get(id string) (Control, bool) {
	c, ok := controlRegistry[id]
	return c, ok
}

func All() []Control {
	return slices.SortedFunc(
		maps.Values(controlRegistry),
		func(a, b Control) int { return compareNumbers(a.ID, b.ID) },
	)
}

func compareNumbers(a, b string) int {
	return slices.CompareFunc(
		strings.Split(a, "."),
		strings.Split(b, "."),
		func(a, b string) int {
			return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
		},
	)
}

func init() {
	registerHostControls()
	registerDaemonControls()
	registerDaemonFilesControls()
	registerImageControls()
	registerContainerRuntimeControls()
	registerSecurityOperationsControls()
	registerSwarmControls()
}

func registerHostControls() {
	Register(Control{
		ID:          "1.1.1",
		Section:     "Host Configuration",
		Title:       "Ensure a separate partition for containers has been created",
		Severity:    finding.SeverityMedium,
		Description: "Docker stores volumes, container settings, and logs under /var/lib/docker. Images and the file systems of containers are there as well, or under /var/lib/containerd with the containerd image store, the default of new installations since Docker 29. Unless they have partitions of their own, both directories share the root filesystem, and a container that fills it up takes the host down.",
		Remediation: "Create a separate partition for /var/lib/docker and, with the containerd image store, another one for /var/lib/containerd. Use LVM or partition management tools during system installation or configuration. A host uses that store if docker info -f '{{.DriverStatus}}' prints io.containerd.snapshotter.v1.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/#daemon-data-directory",
			"https://docs.docker.com/engine/storage/containerd/#disk-space-usage",
		},
	})

	Register(Control{
		ID:          "1.1.2",
		Section:     "Host Configuration",
		Title:       "Ensure only trusted users are allowed to control Docker daemon",
		Severity:    finding.SeverityHigh,
		Description: "The Docker daemon runs as root and provides root-equivalent access to the host. Only trusted users should be members of the docker group or have access to the Docker socket.",
		Remediation: "Remove untrusted users from the docker group. Regularly audit docker group membership. Use sudo for Docker access where appropriate.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/#docker-daemon-attack-surface",
		},
	})

	Register(Control{
		ID:          "1.1.3",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for the Docker daemon",
		Severity:    finding.SeverityMedium,
		Description: "Audit all Docker daemon activities to capture security-relevant events. This helps with forensics and compliance requirements.",
		Remediation: "Install auditd and add rules to audit the Docker daemon: -w /usr/bin/dockerd -k docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.4",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /run/containerd",
		Severity:    finding.SeverityMedium,
		Description: "Audit /run/containerd directory to capture file operations and system calls related to containerd runtime.",
		Remediation: "Add audit rule: -w /run/containerd -k docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.5",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /var/lib/docker",
		Severity:    finding.SeverityMedium,
		Description: "Audit /var/lib/docker directory which contains Docker's volumes, container settings, and logs. Images and the file systems of containers are there as well, or in /var/lib/containerd with the containerd image store, the default of new installations since Docker 29.",
		Remediation: "Add audit rule: -w /var/lib/docker -k docker. With the containerd image store, add one more: -w /var/lib/containerd -k docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
			"https://docs.docker.com/engine/daemon/#daemon-data-directory",
		},
	})

	Register(Control{
		ID:          "1.1.6",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /etc/docker",
		Severity:    finding.SeverityMedium,
		Description: "Audit /etc/docker directory which contains Docker daemon configuration files and certificates.",
		Remediation: "Add audit rule: -w /etc/docker -k docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.7",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - docker.service",
		Severity:    finding.SeverityMedium,
		Description: "Audit docker.service systemd unit file to track changes to Docker daemon service configuration.",
		Remediation: "Add audit rule: -w /usr/lib/systemd/system/docker.service -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.8",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - containerd.sock",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd socket file which is the communication endpoint for containerd.",
		Remediation: "Add audit rule: -w /run/containerd/containerd.sock -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.9",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - docker.socket",
		Severity:    finding.SeverityMedium,
		Description: "Audit docker.socket systemd unit file which manages Docker socket activation.",
		Remediation: "Add audit rule: -w /usr/lib/systemd/system/docker.socket -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.10",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /etc/default/docker",
		Severity:    finding.SeverityMedium,
		Description: "Audit /etc/default/docker file which may contain Docker daemon startup options.",
		Remediation: "Add audit rule: -w /etc/default/docker -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.11",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /etc/docker/daemon.json",
		Severity:    finding.SeverityMedium,
		Description: "Audit /etc/docker/daemon.json which is the primary Docker daemon configuration file.",
		Remediation: "Add audit rule: -w /etc/docker/daemon.json -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.12",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /etc/containerd/config.toml",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd configuration file to track changes to container runtime settings.",
		Remediation: "Add audit rule: -w /etc/containerd/config.toml -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.13",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /etc/sysconfig/docker",
		Severity:    finding.SeverityMedium,
		Description: "Audit /etc/sysconfig/docker file which may contain Docker daemon configuration on Red Hat-based systems.",
		Remediation: "Add audit rule: -w /etc/sysconfig/docker -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.14",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd binary to detect unauthorized changes or execution.",
		Remediation: "Add audit rule: -w /usr/bin/containerd -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.15",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd-shim binary which manages container lifecycle operations. Only containerd 1 has it. Docker 29.6 and newer require containerd 2, which removed it.",
		Remediation: "Where the file exists, add audit rule: -w /usr/bin/containerd-shim -k docker. On hosts with containerd 2, control 1.1.17 covers the only shim that is left.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
			"https://github.com/containerd/containerd/blob/main/docs/containerd-2.0.md#iocontainerdruntimev1linux-and-iocontainerdruncv1-have-been-removed",
		},
	})

	Register(Control{
		ID:          "1.1.16",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim-runc-v1",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd-shim-runc-v1 binary which is the first version of the shim for runc. Only containerd 1 has it. Docker 29.6 and newer require containerd 2, which removed it.",
		Remediation: "Where the file exists, add audit rule: -w /usr/bin/containerd-shim-runc-v1 -k docker. On hosts with containerd 2, control 1.1.17 covers the only shim that is left.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
			"https://github.com/containerd/containerd/blob/main/docs/containerd-2.0.md#iocontainerdruntimev1linux-and-iocontainerdruncv1-have-been-removed",
		},
	})

	Register(Control{
		ID:          "1.1.17",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim-runc-v2",
		Severity:    finding.SeverityMedium,
		Description: "Audit containerd-shim-runc-v2 binary which is the runc v2 runtime shim.",
		Remediation: "Add audit rule: -w /usr/bin/containerd-shim-runc-v2 -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.1.18",
		Section:     "Host Configuration",
		Title:       "Ensure auditing is configured for Docker files and directories - /usr/bin/runc",
		Severity:    finding.SeverityMedium,
		Description: "Audit runc binary which is the low-level container runtime.",
		Remediation: "Add audit rule: -w /usr/bin/runc -k docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening#using-auditctl-for-defining-and-executing-audit-rules_auditing-the-system",
		},
	})

	Register(Control{
		ID:          "1.2.1",
		Section:     "Host Configuration",
		Title:       "Ensure the container host has been hardened",
		Severity:    finding.SeverityHigh,
		Description: "Container hosts should be hardened according to security best practices including minimal installations, regular patching, firewall configuration, and removal of unnecessary services.",
		Remediation: "Follow CIS benchmarks for the host operating system. Implement security hardening guides for your distribution. Remove unnecessary packages and services. Enable and configure host firewall. Keep the system patched and updated.",
		Scored:      false,
		Level:       1,
		References:  []string{"https://www.cisecurity.org/cis-benchmarks/"},
	})

	Register(Control{
		ID:          "1.2.2",
		Section:     "Host Configuration",
		Title:       "Ensure that the version of Docker is up to date",
		Severity:    finding.SeverityMedium,
		Description: "Running outdated Docker versions may expose the system to known vulnerabilities. Regularly update Docker to receive security patches and bug fixes.",
		Remediation: "Regularly check for Docker updates and apply them following your organization's change management process. Subscribe to Docker security announcements.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/install/",
			"https://github.com/moby/moby/releases",
		},
	})
}

func registerDaemonControls() {
	Register(Control{
		ID:          "2.1",
		Section:     "Docker Daemon Configuration",
		Title:       "Run the Docker daemon as a non-root user, if possible",
		Severity:    finding.SeverityMedium,
		Description: "Rootless mode runs the Docker daemon and its containers inside a user namespace. A flaw in the daemon or a container escape then gives an attacker an unprivileged account instead of root.",
		Remediation: "Set up rootless mode as the user who will own the daemon: dockerd-rootless-setuptool.sh install",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/rootless/",
		},
	})

	Register(Control{
		ID:          "2.2",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure network traffic is restricted between containers on the default bridge",
		Severity:    finding.SeverityMedium,
		Description: "By default, all network traffic is allowed between containers on the default bridge network. Containers should not be able to communicate with each other unless explicitly allowed.",
		Remediation: "Run the Docker daemon with --icc=false flag: dockerd --icc=false or set icc: false in daemon.json. Put containers that have to reach each other on a network of their own: docker network create mynet",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/drivers/bridge/#options",
		},
	})

	Register(Control{
		ID:          "2.3",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure the logging level is set to 'info'",
		Severity:    finding.SeverityMedium,
		Description: "Setting the logging level to 'info' provides a reasonable balance between verbosity and security visibility. Debug mode generates excessive logs while error/fatal modes may miss important events.",
		Remediation: "Run the Docker daemon with --log-level=info or set log-level: info in daemon.json.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/logs/#enable-debugging",
			"https://docs.docker.com/reference/cli/dockerd/",
		},
	})

	Register(Control{
		ID:          "2.4",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure Docker is allowed to make changes to iptables",
		Severity:    finding.SeverityMedium,
		Description: "Docker needs to make changes to iptables to set up networking. Disabling this breaks container networking but may be required in specialized environments.",
		Remediation: "Do not run Docker daemon with --iptables=false unless required. Default is --iptables=true.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/packet-filtering-firewalls/#prevent-docker-from-manipulating-firewall-rules",
		},
	})

	Register(Control{
		ID:          "2.5",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure insecure registries are not used",
		Severity:    finding.SeverityHigh,
		Description: "Insecure registries use unencrypted HTTP connections, allowing man-in-the-middle attacks and image tampering.",
		Remediation: "Remove insecure-registries from daemon.json, or the --insecure-registry flag, and serve the registry over TLS. For a private CA, put its certificate in /etc/docker/certs.d/<registry>/ca.crt.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/certificates/",
		},
	})

	Register(Control{
		ID:          "2.6",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure aufs storage driver is not used",
		Severity:    finding.SeverityLow,
		Description: "The aufs storage driver is no longer maintained. Docker Engine 24 removed it, so only older versions can still use it.",
		Remediation: "If docker info shows aufs as the storage driver, save the images you need with docker save, set storage-driver: overlay2 in daemon.json, and then upgrade Docker Engine. Do not set storage-driver on other hosts, because existing images and containers become inaccessible when the driver changes.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/deprecated/#aufs-storage-driver",
			"https://docs.docker.com/engine/storage/drivers/select-storage-driver/#check-your-current-storage-driver",
		},
	})

	Register(Control{
		ID:          "2.7",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure TLS authentication for Docker daemon is configured",
		Severity:    finding.SeverityHigh,
		Description: "Docker daemon listens on a Unix socket by default. If exposed over TCP, it must use TLS to prevent unauthorized access.",
		Remediation: "Configure TLS: dockerd --tlsverify --tlscacert=ca.pem --tlscert=server-cert.pem --tlskey=server-key.pem -H=0.0.0.0:2376",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "2.8",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure the default ulimit is configured appropriately",
		Severity:    finding.SeverityMedium,
		Description: "Default ulimits control resource usage for containers. Proper limits prevent resource exhaustion attacks. With containerd 2, which Docker 29.6 and newer require, containers start with a limit of 1024 open files, like programs on the host.",
		Remediation: "Set limits that fit your workloads, for example: dockerd --default-ulimit nofile=1024:4096. Do not limit nproc this way, because Linux counts it per user and not per container. The --pids-limit option of control 5.29 counts per container.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#default-ulimit-settings",
		},
	})

	Register(Control{
		ID:          "2.9",
		Section:     "Docker Daemon Configuration",
		Title:       "Enable user namespace support",
		Severity:    finding.SeverityInfo,
		Description: "User namespace remapping maps container root to an unprivileged user on the host, providing defense in depth against container escape.",
		Remediation: "Enable user namespaces: dockerd --userns-remap=default or configure in daemon.json with userns-remap: default. Do it on a new installation if you can, because it hides the images and containers that exist already. Docker then stores images with overlay2, because the containerd image store does not support remapping.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/security/userns-remap/",
		},
	})

	Register(Control{
		ID:          "2.10",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure the default cgroup usage has been confirmed",
		Severity:    finding.SeverityMedium,
		Description: "Docker puts containers into a parent cgroup, /docker with the cgroupfs driver and system.slice with the systemd driver. The limits of the parent apply to all containers in it, so another parent has to be a deliberate choice.",
		Remediation: "Do not set --cgroup-parent, or cgroup-parent in daemon.json, unless you have confirmed the limits of that cgroup. The cgroup driver can stay at its default too. Docker uses systemd on hosts with systemd and cgroup v2, and cgroupfs on hosts with cgroup v1.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#default-cgroup-parent",
			"https://docs.docker.com/reference/cli/dockerd/#configure-cgroup-driver",
		},
	})

	Register(Control{
		ID:          "2.11",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure base device size is not changed until needed",
		Severity:    finding.SeverityLow,
		Description: "The base device size belongs to the devicemapper storage driver. The default of 10GB is suitable for most use cases, and increasing it unnecessarily wastes resources. Docker Engine 25 removed the driver, so only older versions have this setting.",
		Remediation: "On Docker Engine 24 and older, do not set --storage-opt dm.basesize unless required. Evaluate actual container storage needs first.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/storage/drivers/device-mapper-driver/",
			"https://docs.docker.com/engine/deprecated/#device-mapper-storage-driver",
		},
	})

	Register(Control{
		ID:          "2.12",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure that authorization for Docker client commands is enabled",
		Severity:    finding.SeverityHigh,
		Description: "Authorization plugins provide fine-grained access control for Docker commands, enforcing policies beyond basic authentication.",
		Remediation: "Use authorization plugin: dockerd --authorization-plugin=<plugin_name>",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/extend/plugins_authorization/",
		},
	})

	Register(Control{
		ID:          "2.13",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure centralized and remote logging is configured",
		Severity:    finding.SeverityMedium,
		Description: "Centralized logging enables security monitoring, incident response, and compliance. Logs should be sent to a remote system.",
		Remediation: "Configure remote logging driver: dockerd --log-driver=syslog --log-opt syslog-address=tcp://192.x.x.x:514",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/logging/configure/#configure-the-default-logging-driver",
		},
	})

	Register(Control{
		ID:          "2.14",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure containers are restricted from acquiring new privileges",
		Severity:    finding.SeverityHigh,
		Description: "The no-new-privileges flag prevents privilege escalation through setuid binaries and other mechanisms.",
		Remediation: "Set daemon-wide: dockerd --no-new-privileges or in daemon.json: no-new-privileges: true",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/",
		},
	})

	Register(Control{
		ID:          "2.15",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure live restore is enabled",
		Severity:    finding.SeverityLow,
		Description: "Live restore keeps containers running when the Docker daemon is unavailable, improving availability.",
		Remediation: "Enable live restore: dockerd --live-restore or set live-restore: true in daemon.json.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/live-restore/",
		},
	})

	Register(Control{
		ID:          "2.16",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure Userland Proxy is Disabled",
		Severity:    finding.SeverityLow,
		Description: "The userland proxy is slower than hairpin NAT mode and not needed in most environments.",
		Remediation: "Disable userland proxy: dockerd --userland-proxy=false or set userland-proxy: false in daemon.json. Published ports of IPv4-only networks are then no longer reachable through the IPv6 addresses of the host.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/port-publishing/#publishing-ports",
			"https://docs.docker.com/reference/cli/dockerd/",
		},
	})

	Register(Control{
		ID:          "2.17",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure that a daemon-wide custom seccomp profile is applied if appropriate",
		Severity:    finding.SeverityHigh,
		Description: "Custom seccomp profiles can further restrict syscalls beyond Docker's default profile based on application needs.",
		Remediation: "Keep the built-in profile if it is adequate, as Docker recommends. Otherwise apply a custom one: dockerd --seccomp-profile=/path/to/seccomp/profile.json",
		Scored:      false,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/security/seccomp/",
		},
	})

	Register(Control{
		ID:          "2.18",
		Section:     "Docker Daemon Configuration",
		Title:       "Ensure that experimental features are not implemented in production",
		Severity:    finding.SeverityLow,
		Description: "Experimental features may be unstable and have security vulnerabilities. They should not be used in production.",
		Remediation: "Do not enable experimental features: Ensure experimental: false in daemon.json or no --experimental flag.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/",
		},
	})
}

func registerDaemonFilesControls() {
	Register(Control{
		ID:          "3.1",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the docker.service file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The docker.service file contains Docker daemon configuration. Incorrect ownership could allow unauthorized modifications.",
		Remediation: "Set ownership to root:root: chown root:root /usr/lib/systemd/system/docker.service",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/remote-access/#configuring-remote-access-with-systemd-unit-file",
		},
	})

	Register(Control{
		ID:          "3.2",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that docker.service file permissions are appropriately set",
		Severity:    finding.SeverityHigh,
		Description: "The docker.service file should not be writable by non-root users to prevent tampering.",
		Remediation: "Set permissions to 644 or more restrictive: chmod 644 /usr/lib/systemd/system/docker.service",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/remote-access/#configuring-remote-access-with-systemd-unit-file",
		},
	})

	Register(Control{
		ID:          "3.3",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that docker.socket file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The docker.socket file manages Docker socket activation. Incorrect ownership allows unauthorized modifications.",
		Remediation: "Set ownership to root:root: chown root:root /usr/lib/systemd/system/docker.socket",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#daemon-socket-option",
		},
	})

	Register(Control{
		ID:          "3.4",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that docker.socket file permissions are set to 644 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The docker.socket file should not be writable by non-root users.",
		Remediation: "Set permissions to 644 or more restrictive: chmod 644 /usr/lib/systemd/system/docker.socket",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#daemon-socket-option",
		},
	})

	Register(Control{
		ID:          "3.5",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the /etc/docker directory ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The /etc/docker directory contains Docker configuration including certificates and daemon configuration.",
		Remediation: "Set ownership to root:root: chown root:root /etc/docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/#configuration-file",
		},
	})

	Register(Control{
		ID:          "3.6",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that /etc/docker directory permissions are set to 755 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The /etc/docker directory should not be writable by non-root users.",
		Remediation: "Set permissions to 755 or more restrictive: chmod 755 /etc/docker",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/daemon/#configuration-file",
		},
	})

	Register(Control{
		ID:          "3.7",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that registry certificate file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "Registry certificates authenticate communication with container registries and must be protected.",
		Remediation: "Set ownership to root:root for certificate files: chown root:root /etc/docker/certs.d/<registry>/*",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/certificates/",
		},
	})

	Register(Control{
		ID:          "3.8",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that registry certificate file permissions are set to 444 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "Registry certificates should be readable but not writable to prevent tampering.",
		Remediation: "Set permissions to 444 or more restrictive: chmod 444 /etc/docker/certs.d/<registry>/*.crt /etc/docker/certs.d/<registry>/*.cert. The *.key files next to them are private keys, so set those to 400.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/certificates/",
		},
	})

	Register(Control{
		ID:          "3.9",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that TLS CA certificate file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The TLS CA certificate validates Docker daemon TLS connections and must be protected.",
		Remediation: "Set ownership to root:root: chown root:root <CA_certificate_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.10",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that TLS CA certificate file permissions are set to 444 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The TLS CA certificate should be readable but not writable.",
		Remediation: "Set permissions to 444 or more restrictive: chmod 444 <CA_certificate_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.11",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that Docker server certificate file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The Docker server certificate authenticates the daemon and must be protected.",
		Remediation: "Set ownership to root:root: chown root:root <server_certificate_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.12",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Docker server certificate file permissions are set to 444 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The Docker server certificate should be readable but not writable.",
		Remediation: "Set permissions to 444 or more restrictive: chmod 444 <server_certificate_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.13",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Docker server certificate key file ownership is set to root:root",
		Severity:    finding.SeverityCritical,
		Description: "The Docker server private key must be protected with strict ownership to prevent unauthorized access.",
		Remediation: "Set ownership to root:root: chown root:root <server_key_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.14",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Docker server certificate key file permissions are set to 400",
		Severity:    finding.SeverityCritical,
		Description: "The Docker server private key should only be readable by root.",
		Remediation: "Set permissions to 400: chmod 400 <server_key_file>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/protect-access/",
		},
	})

	Register(Control{
		ID:          "3.15",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Docker socket file ownership is set to root:docker",
		Severity:    finding.SeverityHigh,
		Description: "The Docker socket file grants access to the Docker daemon and must have proper ownership.",
		Remediation: "Set ownership to root:docker: chown root:docker /var/run/docker.sock",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/install/linux-postinstall/",
		},
	})

	Register(Control{
		ID:          "3.16",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Docker socket file permissions are set to 660 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The Docker socket should only be accessible by root and docker group members.",
		Remediation: "Set permissions to 660 or more restrictive: chmod 660 /var/run/docker.sock",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/install/linux-postinstall/",
		},
	})

	Register(Control{
		ID:          "3.17",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the daemon.json file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The daemon.json file contains Docker daemon configuration and must be protected.",
		Remediation: "Set ownership to root:root: chown root:root /etc/docker/daemon.json",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#daemon-configuration-file",
		},
	})

	Register(Control{
		ID:          "3.18",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that daemon.json file permissions are set to 644 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The daemon.json file should not be writable by non-root users.",
		Remediation: "Set permissions to 644 or more restrictive: chmod 644 /etc/docker/daemon.json",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/dockerd/#daemon-configuration-file",
		},
	})

	Register(Control{
		ID:          "3.19",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the /etc/default/docker file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The /etc/default/docker file may contain Docker daemon startup configuration.",
		Remediation: "Set ownership to root:root: chown root:root /etc/default/docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://github.com/moby/moby/blob/master/contrib/init/sysvinit-debian/docker.default",
		},
	})

	Register(Control{
		ID:          "3.20",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the /etc/default/docker file permissions are set to 644 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The /etc/default/docker file should not be writable by non-root users.",
		Remediation: "Set permissions to 644 or more restrictive: chmod 644 /etc/default/docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://github.com/moby/moby/blob/master/contrib/init/sysvinit-debian/docker.default",
		},
	})

	Register(Control{
		ID:          "3.21",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the /etc/sysconfig/docker file permissions are set to 644 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The /etc/sysconfig/docker file should not be writable by non-root users.",
		Remediation: "Set permissions to 644 or more restrictive: chmod 644 /etc/sysconfig/docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://github.com/moby/moby/blob/master/contrib/init/sysvinit-redhat/docker.sysconfig",
		},
	})

	Register(Control{
		ID:          "3.22",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the /etc/sysconfig/docker file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "On Red Hat-based systems, /etc/sysconfig/docker may contain daemon configuration.",
		Remediation: "Set ownership to root:root: chown root:root /etc/sysconfig/docker",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://github.com/moby/moby/blob/master/contrib/init/sysvinit-redhat/docker.sysconfig",
		},
	})

	Register(Control{
		ID:          "3.23",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Containerd socket file ownership is set to root:root",
		Severity:    finding.SeverityHigh,
		Description: "The containerd socket provides access to the container runtime and must be protected.",
		Remediation: "Set ownership to root:root: chown root:root /run/containerd/containerd.sock",
		Scored:      true,
		Level:       1,
		References:  []string{"https://containerd.io/docs/"},
	})

	Register(Control{
		ID:          "3.24",
		Section:     "Docker Daemon Configuration Files",
		Title:       "Ensure that the Containerd socket file permissions are set to 660 or more restrictive",
		Severity:    finding.SeverityHigh,
		Description: "The containerd socket should have restrictive permissions to prevent unauthorized access.",
		Remediation: "Set permissions to 660 or more restrictive: chmod 660 /run/containerd/containerd.sock",
		Scored:      true,
		Level:       1,
		References:  []string{"https://containerd.io/docs/"},
	})
}

func registerImageControls() {
	Register(Control{
		ID:          "4.1",
		Section:     "Container Images and Build Files",
		Title:       "Ensure that a user for the container has been created",
		Severity:    finding.SeverityMedium,
		Description: "Running containers as root increases the risk of container escape and host compromise. A dedicated non-root user should be created for the container.",
		Remediation: "Create a user in the Dockerfile with RUN useradd --uid 1000 appuser, and switch to it with USER appuser on a line of its own.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/build/building/best-practices/#user",
		},
	})

	Register(Control{
		ID:          "4.2",
		Section:     "Container Images and Build Files",
		Title:       "Ensure that containers use only trusted base images",
		Severity:    finding.SeverityHigh,
		Description: "Base images from untrusted sources may contain malware, backdoors, or vulnerabilities. Use official images or build from scratch.",
		Remediation: "Use official images from Docker Hub or build your own base images. Implement image scanning and approval processes.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/docker-hub/image-library/trusted-content/#docker-official-images",
		},
	})

	Register(Control{
		ID:          "4.3",
		Section:     "Container Images and Build Files",
		Title:       "Ensure that unnecessary packages are not installed in the container",
		Severity:    finding.SeverityMedium,
		Description: "Every package increases the attack surface. Install only required packages and remove package managers after installation.",
		Remediation: "Use minimal base images like alpine. Remove unnecessary packages. Use multi-stage builds to exclude build dependencies.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/build/building/best-practices/#dont-install-unnecessary-packages",
		},
	})

	Register(Control{
		ID:          "4.4",
		Section:     "Container Images and Build Files",
		Title:       "Ensure images are scanned and rebuilt to include security patches",
		Severity:    finding.SeverityHigh,
		Description: "Container images should be regularly scanned for vulnerabilities and rebuilt with security patches.",
		Remediation: "Implement automated image scanning in CI/CD pipelines. Rebuild images regularly with updated base images. Use tools like Trivy, Clair, or Docker Scout.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/scout/",
			"https://docs.docker.com/build/building/best-practices/#rebuild-your-images-often",
		},
	})

	Register(Control{
		ID:          "4.5",
		Section:     "Container Images and Build Files",
		Title:       "Ensure Content trust for Docker is Enabled",
		Severity:    finding.SeverityInfo,
		Description: "Docker Content Trust let the Docker client accept only image tags that were signed through a Notary server. Docker has retired it. notary.docker.io, the server for Docker Hub, was shut down on December 8, 2026, and the client of Docker 29 no longer supports Content Trust. The control is still part of CIS Docker 1.6.0.",
		Remediation: "Do not set DOCKER_CONTENT_TRUST, and remove it where it is set, for example in /etc/environment or in CI settings. With this variable, Docker 28 and older cannot pull images from Docker Hub by tag. Docker 29 ignores it without a warning, so it protects nothing. Pin images by digest instead, as in FROM alpine:3.22@sha256:<digest>, and verify signatures before use, as control 4.12 describes. Neither needs an account.",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/retired/#docker-content-trust-dct",
			"https://docs.docker.com/docker-hub/image-library/trusted-content/#troubleshooting-failed-pulls",
			"https://docs.docker.com/build/building/best-practices/#pin-base-image-versions",
			"https://www.docker.com/blog/docker-content-trust-retirement-and-migration-guidance/",
		},
	})

	Register(Control{
		ID:          "4.6",
		Section:     "Container Images and Build Files",
		Title:       "Ensure that HEALTHCHECK instructions have been added to container images",
		Severity:    finding.SeverityLow,
		Description: "A health check tells Docker whether the application in a container still works, not only whether its process still runs. The result is in docker ps, and Swarm replaces a container that fails its check. Without Swarm, Docker does not restart it.",
		Remediation: "Add HEALTHCHECK instruction to Dockerfile: HEALTHCHECK CMD curl -f http://localhost/ || exit 1",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/dockerfile/#healthcheck",
		},
	})

	Register(Control{
		ID:          "4.7",
		Section:     "Container Images and Build Files",
		Title:       "Ensure update instructions are not used alone in Dockerfiles",
		Severity:    finding.SeverityLow,
		Description: "Separating update and install instructions can lead to caching issues and outdated packages being used.",
		Remediation: "Combine update and install in single RUN instruction: RUN apt-get update && apt-get install -y package && rm -rf /var/lib/apt/lists/*",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/build/building/best-practices/#apt-get",
		},
	})

	Register(Control{
		ID:          "4.8",
		Section:     "Container Images and Build Files",
		Title:       "Ensure setuid and setgid permissions are removed",
		Severity:    finding.SeverityMedium,
		Description: "Setuid and setgid binaries can be exploited for privilege escalation. Remove these permissions if not required.",
		Remediation: "Remove setuid/setgid bits: RUN find / -perm /6000 -type f -exec chmod a-s {} \\; || true. The no-new-privileges option of control 5.26 makes them ineffective at run time.",
		Scored:      false,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#security-opt",
		},
	})

	Register(Control{
		ID:          "4.9",
		Section:     "Container Images and Build Files",
		Title:       "Ensure that COPY is used instead of ADD in Dockerfiles",
		Severity:    finding.SeverityLow,
		Description: "ADD has implicit behavior with URLs and tar archives that can introduce security risks. COPY is more predictable.",
		Remediation: "Use COPY instead of ADD unless you need ADD's tar extraction or URL fetching features.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/build/building/best-practices/#add-or-copy",
		},
	})

	Register(Control{
		ID:          "4.10",
		Section:     "Container Images and Build Files",
		Title:       "Ensure secrets are not stored in Dockerfiles",
		Severity:    finding.SeverityHigh,
		Description: "Secrets in Dockerfiles are stored in image layers and can be extracted even after deletion. This exposes sensitive credentials.",
		Remediation: "Use Docker BuildKit secrets: RUN --mount=type=secret,id=mysecret cat /run/secrets/mysecret. Or use runtime secrets via environment variables or volume mounts.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/build/building/secrets/",
		},
	})

	Register(Control{
		ID:          "4.11",
		Section:     "Container Images and Build Files",
		Title:       "Ensure only verified packages are installed",
		Severity:    finding.SeverityHigh,
		Description: "Installing unverified packages can introduce malware or vulnerabilities. Always verify package signatures.",
		Remediation: "Leave the signature checks of the package manager on. For apt, avoid --allow-unauthenticated and [trusted=yes]. For dnf, keep gpgcheck=1 in dnf.conf. Compare files you download yourself with a checksum, for example: ADD --checksum=sha256:<digest> <url> <path>",
		Scored:      false,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/dockerfile/#add---checksum",
		},
	})

	Register(Control{
		ID:          "4.12",
		Section:     "Container Images and Build Files",
		Title:       "Ensure all signed artifacts are validated",
		Severity:    finding.SeverityMedium,
		Description: "A signature only protects an artifact when someone checks it. An image or package whose signature is never validated can be replaced without anyone noticing.",
		Remediation: "Validate signatures before use, for example: cosign verify --key cosign.pub <image>",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.sigstore.dev/cosign/verifying/verify/",
		},
	})
}

func registerContainerRuntimeControls() {
	Register(Control{
		ID:          "5.1",
		Section:     "Container Runtime",
		Title:       "Ensure swarm mode is not Enabled, if not needed",
		Severity:    finding.SeverityMedium,
		Description: "Docker Swarm mode introduces additional attack surface. Disable it if not required for orchestration.",
		Remediation: "Leave swarm if not needed: docker swarm leave --force",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/swarm/leave/",
		},
	})

	Register(Control{
		ID:          "5.2",
		Section:     "Container Runtime",
		Title:       "Ensure that, if applicable, an AppArmor Profile is enabled",
		Severity:    finding.SeverityHigh,
		Description: "AppArmor protects the host OS and applications from security threats by restricting container capabilities and access to resources.",
		Remediation: "Run containers with an AppArmor profile: docker run --security-opt apparmor=docker-default <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/apparmor/",
		},
	})

	Register(Control{
		ID:          "5.3",
		Section:     "Container Runtime",
		Title:       "Ensure that, if applicable, SELinux security options are set",
		Severity:    finding.SeverityHigh,
		Description: "SELinux provides mandatory access control for containers. Security options should be configured when SELinux is enabled.",
		Remediation: "Set selinux-enabled: true in daemon.json, because Docker does not use SELinux by default. Then run containers with SELinux options: docker run --security-opt label=level:s0:c100,c200 <image>",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#security-opt",
		},
	})

	Register(Control{
		ID:          "5.4",
		Section:     "Container Runtime",
		Title:       "Ensure that Linux kernel capabilities are restricted within containers",
		Severity:    finding.SeverityCritical,
		Description: "By default, Docker starts containers with a restricted set of Linux kernel capabilities. Additional capabilities should not be added unless explicitly required.",
		Remediation: "Remove all capabilities and add only required ones: docker run --cap-drop=ALL --cap-add=CHOWN <image>. Ports below 1024 need NET_BIND_SERVICE only on the network of the host.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities",
		},
	})

	Register(Control{
		ID:          "5.5",
		Section:     "Container Runtime",
		Title:       "Ensure that privileged containers are not used",
		Severity:    finding.SeverityCritical,
		Description: "Privileged containers have all Linux kernel capabilities and can access host devices. This effectively disables all security features and allows full host access.",
		Remediation: "Do not run containers with --privileged flag. Use specific capabilities or device access instead.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#privileged",
		},
	})

	Register(Control{
		ID:          "5.6",
		Section:     "Container Runtime",
		Title:       "Ensure sensitive host system directories are not mounted on containers",
		Severity:    finding.SeverityCritical,
		Description: "Mounting sensitive host directories like /, /boot, /dev, /etc, /lib, /proc, /sys, or /usr can allow container escape and host compromise.",
		Remediation: "Do not mount sensitive host directories. Use Docker volumes for data persistence instead.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/storage/bind-mounts/#considerations-and-constraints",
			"https://docs.docker.com/engine/storage/volumes/",
		},
	})

	Register(Control{
		ID:          "5.7",
		Section:     "Container Runtime",
		Title:       "Ensure sshd is not run within containers",
		Severity:    finding.SeverityMedium,
		Description: "Running SSH daemon in containers contradicts container design principles and increases attack surface. Use docker exec for access instead.",
		Remediation: "Do not run sshd in containers. Use docker exec for administrative access. For multiple processes, use supervisord or similar.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/exec/",
		},
	})

	Register(Control{
		ID:          "5.8",
		Section:     "Container Runtime",
		Title:       "Ensure privileged ports are not mapped within containers",
		Severity:    finding.SeverityInfo,
		Description: "On the host only privileged programs may open a port below 1024, so clients expect a trusted service there. Docker opens such a port for any container that asks for it.",
		Remediation: "Use non-privileged ports (1024+) on the host, for example docker run -p 8080:80 <image>, and configure port forwarding externally if needed. The port inside the container does not matter, because a container with a network of its own needs no privileges for any port.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/port-publishing/#publishing-ports",
		},
	})

	Register(Control{
		ID:          "5.9",
		Section:     "Container Runtime",
		Title:       "Ensure that only needed ports are open on the container",
		Severity:    finding.SeverityMedium,
		Description: "Every exposed port increases attack surface. Only expose ports that are actually required.",
		Remediation: "Review and minimize exposed ports. Remove unnecessary EXPOSE directives from Dockerfile. Use -p flag judiciously.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/dockerfile/#expose",
		},
	})

	Register(Control{
		ID:          "5.10",
		Section:     "Container Runtime",
		Title:       "Ensure that the host's network namespace is not shared",
		Severity:    finding.SeverityHigh,
		Description: "Sharing the host's network namespace allows the container to access host network interfaces and listen on any port, bypassing network isolation.",
		Remediation: "Do not run containers with --network=host. Use bridge networking instead.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/drivers/host/",
		},
	})

	Register(Control{
		ID:          "5.11",
		Section:     "Container Runtime",
		Title:       "Ensure that the memory usage for containers is limited",
		Severity:    finding.SeverityMedium,
		Description: "Without memory limits, a container can exhaust all available host memory, causing denial of service.",
		Remediation: "Run containers with --memory flag: docker run --memory 512m <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/containers/resource_constraints/#limit-a-containers-access-to-memory",
		},
	})

	Register(Control{
		ID:          "5.12",
		Section:     "Container Runtime",
		Title:       "Ensure that CPU priority is set appropriately on containers",
		Severity:    finding.SeverityMedium,
		Description: "Without CPU limits, a container can consume all available CPU resources, starving other containers and host processes.",
		Remediation: "Run containers with CPU constraints: docker run --cpus=0.5 <image> or --cpu-shares=512 <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/containers/resource_constraints/#cpu",
		},
	})

	Register(Control{
		ID:          "5.13",
		Section:     "Container Runtime",
		Title:       "Ensure that the container's root filesystem is mounted as read only",
		Severity:    finding.SeverityMedium,
		Description: "A read-only root filesystem prevents attackers from modifying container binaries or adding malware after compromise.",
		Remediation: "Run containers with --read-only flag: docker run --read-only --tmpfs /tmp <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#read-only",
			"https://docs.docker.com/engine/storage/tmpfs/",
		},
	})

	Register(Control{
		ID:          "5.14",
		Section:     "Container Runtime",
		Title:       "Ensure that incoming container traffic is bound to a specific host interface",
		Severity:    finding.SeverityInfo,
		Description: "A port that is published without an address, or on 0.0.0.0, is open on all network interfaces of the host. Bind it to one address to reduce exposure.",
		Remediation: "Bind to a specific address: docker run -p 127.0.0.1:8080:80 <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/port-publishing/#publishing-ports",
		},
	})

	Register(Control{
		ID:          "5.15",
		Section:     "Container Runtime",
		Title:       "Ensure that the 'on-failure' container restart policy is set to '5'",
		Severity:    finding.SeverityLow,
		Description: "Unlimited restart attempts can mask underlying issues and enable denial of service. Limit restart attempts.",
		Remediation: "Set restart policy: docker run --restart=on-failure:5 <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/containers/start-containers-automatically/#use-a-restart-policy",
		},
	})

	Register(Control{
		ID:          "5.16",
		Section:     "Container Runtime",
		Title:       "Ensure that the host's process namespace is not shared",
		Severity:    finding.SeverityHigh,
		Description: "Sharing the PID namespace with the host allows the container to see and send signals to all host processes, enabling attacks.",
		Remediation: "Do not run containers with --pid=host.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#pid",
		},
	})

	Register(Control{
		ID:          "5.17",
		Section:     "Container Runtime",
		Title:       "Ensure that the host's IPC namespace is not shared",
		Severity:    finding.SeverityHigh,
		Description: "Sharing the IPC namespace with the host allows the container to access shared memory and semaphores on the host, enabling information disclosure.",
		Remediation: "Do not run containers with --ipc=host.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#ipc",
		},
	})

	Register(Control{
		ID:          "5.18",
		Section:     "Container Runtime",
		Title:       "Ensure that host devices are not directly exposed to containers",
		Severity:    finding.SeverityHigh,
		Description: "Exposing host devices to containers with --device gives containers direct hardware access, which can be exploited.",
		Remediation: "Avoid using --device flag unless absolutely necessary. By default the container may read, write, and create the device. Allow only what it needs, for example: docker run --device=/dev/ttyUSB0:/dev/ttyUSB0:r <image>",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#device",
		},
	})

	Register(Control{
		ID:          "5.19",
		Section:     "Container Runtime",
		Title:       "Ensure that the default ulimit is overwritten at runtime if needed",
		Severity:    finding.SeverityLow,
		Description: "Default ulimits may not be appropriate for all applications. Override them when necessary.",
		Remediation: "Set ulimits at runtime: docker run --ulimit nofile=1024:2048 <image>",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#ulimit",
		},
	})

	Register(Control{
		ID:          "5.20",
		Section:     "Container Runtime",
		Title:       "Ensure mount propagation mode is not set to shared",
		Severity:    finding.SeverityMedium,
		Description: "Shared mount propagation allows containers to modify host mounts, which can be exploited for container escape.",
		Remediation: "Use private or slave mount propagation: docker run -v /host:/container:slave <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/storage/bind-mounts/#configure-bind-propagation",
		},
	})

	Register(Control{
		ID:          "5.21",
		Section:     "Container Runtime",
		Title:       "Ensure that the host's UTS namespace is not shared",
		Severity:    finding.SeverityMedium,
		Description: "Sharing the UTS namespace with the host allows the container to change the hostname and domain name of the host system.",
		Remediation: "Do not run containers with --uts=host.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#uts",
		},
	})

	Register(Control{
		ID:          "5.22",
		Section:     "Container Runtime",
		Title:       "Ensure the default seccomp profile is not Disabled",
		Severity:    finding.SeverityHigh,
		Description: "Seccomp filters restrict the system calls that can be made from a container, significantly reducing the attack surface.",
		Remediation: "Do not run containers with --security-opt seccomp=unconfined. Name the profile, so that it does not depend on the default of the daemon: docker run --security-opt seccomp=builtin <image> for the one that comes with Docker, or seccomp=<file> for your own.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/seccomp/",
			"https://docs.docker.com/reference/cli/docker/container/run/#security-opt",
		},
	})

	Register(Control{
		ID:          "5.23",
		Section:     "Container Runtime",
		Title:       "Ensure that docker exec commands are not used with the privileged option",
		Severity:    finding.SeverityHigh,
		Description: "Using docker exec with --privileged grants full privileges inside the container, bypassing security controls.",
		Remediation: "Do not use docker exec --privileged. It has no option for single capabilities. If a command needs one, create the container with it: docker run --cap-add=<capability> <image>",
		Scored:      true,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/exec/#privileged",
		},
	})

	Register(Control{
		ID:          "5.24",
		Section:     "Container Runtime",
		Title:       "Ensure that docker exec commands are not used with the user=root option",
		Severity:    finding.SeverityMedium,
		Description: "Executing commands as root in containers should be avoided unless absolutely necessary.",
		Remediation: "Avoid docker exec --user=root. Use non-privileged users for exec operations.",
		Scored:      false,
		Level:       2,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/exec/#options",
		},
	})

	Register(Control{
		ID:          "5.25",
		Section:     "Container Runtime",
		Title:       "Ensure that cgroup usage is confirmed",
		Severity:    finding.SeverityLow,
		Description: "The --cgroup-parent option puts a container into another cgroup than the daemon would. The limits of that cgroup then apply, so the container can end up with more resources than planned.",
		Remediation: "Do not use --cgroup-parent unless strictly required. This command shows the setting of a container, which is empty by default: docker inspect --format '{{.HostConfig.CgroupParent}}' <container>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#cgroup-parent",
		},
	})

	Register(Control{
		ID:          "5.26",
		Section:     "Container Runtime",
		Title:       "Ensure that the container is restricted from acquiring additional privileges",
		Severity:    finding.SeverityHigh,
		Description: "A process can gain new privileges through setuid/setgid binaries. The no-new-privileges flag prevents this escalation.",
		Remediation: "Run containers with --security-opt no-new-privileges: docker run --security-opt=no-new-privileges <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#security-opt",
		},
	})

	Register(Control{
		ID:          "5.27",
		Section:     "Container Runtime",
		Title:       "Ensure that container health is checked at runtime",
		Severity:    finding.SeverityLow,
		Description: "A health check at run time also covers images without a HEALTHCHECK instruction. Docker marks a container that fails its check as unhealthy, and Swarm replaces it.",
		Remediation: "Use --health-cmd at runtime or HEALTHCHECK in Dockerfile: docker run --health-cmd='curl -f http://localhost/ || exit 1' <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/containers/run/#healthchecks",
		},
	})

	Register(Control{
		ID:          "5.28",
		Section:     "Container Runtime",
		Title:       "Ensure that Docker commands always make use of the latest version of their image",
		Severity:    finding.SeverityLow,
		Description: "docker run uses the local copy of an image if there is one, even when the registry has a newer build of the same tag. Containers can then run with vulnerabilities that were fixed long ago.",
		Remediation: "Pull before you run, with docker pull <image> or docker run --pull=always <image>, and remove outdated local images.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#pull",
		},
	})

	Register(Control{
		ID:          "5.29",
		Section:     "Container Runtime",
		Title:       "Ensure that the PIDs cgroup limit is used",
		Severity:    finding.SeverityMedium,
		Description: "Without PID limits, a container can fork-bomb and exhaust the host's process table, causing denial of service.",
		Remediation: "Run containers with --pids-limit flag: docker run --pids-limit=100 <image>",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#options",
		},
	})

	Register(Control{
		ID:          "5.30",
		Section:     "Container Runtime",
		Title:       "Ensure that Docker's default bridge 'docker0' is not used",
		Severity:    finding.SeverityMedium,
		Description: "The default docker0 bridge allows all containers to communicate. Use user-defined networks for better isolation and DNS resolution.",
		Remediation: "Create user-defined networks: docker network create mynet && docker run --network=mynet <image>",
		Scored:      false,
		Level:       2,
		References: []string{
			"https://docs.docker.com/engine/network/drivers/bridge/#differences-between-user-defined-bridges-and-the-default-bridge",
		},
	})

	Register(Control{
		ID:          "5.31",
		Section:     "Container Runtime",
		Title:       "Ensure that the host's user namespaces are not shared",
		Severity:    finding.SeverityHigh,
		Description: "Disabling user namespace remapping runs containers with host user IDs, increasing risk of container escape.",
		Remediation: "Do not run containers with --userns=host. Use user namespace remapping.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/userns-remap/#disable-namespace-remapping-for-a-container",
		},
	})

	Register(Control{
		ID:          "5.32",
		Section:     "Container Runtime",
		Title:       "Ensure that the Docker socket is not mounted inside any containers",
		Severity:    finding.SeverityCritical,
		Description: "Mounting the Docker socket gives containers full control over the Docker daemon, enabling trivial container escape and host compromise.",
		Remediation: "Do not mount /var/run/docker.sock inside containers. The --use-api-socket option of docker run mounts it as well. Build images with BuildKit in rootless mode instead, and give tools that need the Docker API a proxy that only lets the necessary requests through. Docker-in-Docker is no alternative, because it needs a privileged container.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/security/#docker-daemon-attack-surface",
		},
	})
}

func registerSecurityOperationsControls() {
	Register(Control{
		ID:          "6.1",
		Section:     "Docker Security Operations",
		Title:       "Ensure that image sprawl is avoided",
		Severity:    finding.SeverityLow,
		Description: "Unused images waste disk space and may contain unpatched vulnerabilities. Regularly prune unused images.",
		Remediation: "Remove unused images regularly: docker image prune -a. Implement automated cleanup policies.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/image/prune/",
		},
	})

	Register(Control{
		ID:          "6.2",
		Section:     "Docker Security Operations",
		Title:       "Ensure that container sprawl is avoided",
		Severity:    finding.SeverityLow,
		Description: "Stopped containers consume disk space and may contain sensitive data in their filesystems. Regularly remove stopped containers.",
		Remediation: "Remove stopped containers: docker container prune. Implement automated cleanup policies.",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/prune/",
		},
	})
}

func registerSwarmControls() {
	Register(Control{
		ID:          "7.1",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that the minimum number of manager nodes have been created in a swarm",
		Severity:    finding.SeverityMedium,
		Description: "Manager nodes maintain swarm state. Use an odd number (3 or 5) for quorum and high availability.",
		Remediation: "Deploy 3 or 5 manager nodes for production swarms to ensure fault tolerance and quorum.",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/admin_guide/",
		},
	})

	Register(Control{
		ID:          "7.2",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that swarm services are bound to a specific host interface",
		Severity:    finding.SeverityMedium,
		Description: "Binding swarm services to all interfaces may expose them unnecessarily. Bind to specific interfaces.",
		Remediation: "Bind services to specific interfaces using --listen-addr when initializing or joining swarm, for example: docker swarm init --listen-addr 10.0.0.1:2377",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/reference/cli/docker/swarm/init/#listen-addr",
		},
	})

	Register(Control{
		ID:          "7.3",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that all Docker swarm overlay networks are encrypted",
		Severity:    finding.SeverityHigh,
		Description: "Swarm overlay networks should use encryption to protect data in transit between nodes.",
		Remediation: "Enable overlay network encryption: docker network create --opt encrypted --driver overlay mynet",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/network/drivers/overlay/#encrypt-traffic-on-an-overlay-network",
		},
	})

	Register(Control{
		ID:          "7.4",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that Docker's secret management commands are used for managing secrets in a swarm cluster",
		Severity:    finding.SeverityHigh,
		Description: "Docker secrets provide secure secret distribution to swarm services. Use them instead of environment variables.",
		Remediation: "Create and use secrets: docker secret create my_secret secret.txt && docker service create --secret my_secret myimage",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/secrets/",
		},
	})

	Register(Control{
		ID:          "7.5",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that swarm manager is run in auto-lock mode",
		Severity:    finding.SeverityHigh,
		Description: "Auto-lock mode protects swarm encryption keys at rest by requiring an unlock key to start the manager.",
		Remediation: "Enable auto-lock: docker swarm init --autolock or docker swarm update --autolock=true",
		Scored:      true,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/swarm_manager_locking/",
		},
	})

	Register(Control{
		ID:          "7.6",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that the swarm manager auto-lock key is rotated periodically",
		Severity:    finding.SeverityMedium,
		Description: "Regular key rotation limits the impact of key compromise.",
		Remediation: "Rotate unlock key: docker swarm unlock-key --rotate",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/swarm_manager_locking/",
		},
	})

	Register(Control{
		ID:          "7.7",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that node certificates are rotated as appropriate",
		Severity:    finding.SeverityMedium,
		Description: "Node certificates authenticate swarm nodes. Regular rotation limits exposure from compromised certificates.",
		Remediation: "Set certificate expiry: docker swarm update --cert-expiry 720h",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/how-swarm-mode-works/pki/",
		},
	})

	Register(Control{
		ID:          "7.8",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that CA certificates are rotated as appropriate",
		Severity:    finding.SeverityHigh,
		Description: "The swarm CA certificate signs all node certificates. Rotate it periodically or after compromise.",
		Remediation: "Rotate CA certificate: docker swarm ca --rotate",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/how-swarm-mode-works/pki/",
		},
	})

	Register(Control{
		ID:          "7.9",
		Section:     "Docker Swarm Configuration",
		Title:       "Ensure that management plane traffic is separated from data plane traffic",
		Severity:    finding.SeverityMedium,
		Description: "Separating management and data plane traffic improves security and performance.",
		Remediation: "Use separate networks for management and data plane traffic: docker swarm init --advertise-addr 10.0.0.1 --data-path-addr 192.168.0.1",
		Scored:      false,
		Level:       1,
		References: []string{
			"https://docs.docker.com/engine/swarm/networking/#use-a-separate-interface-for-control-and-data-traffic",
		},
	})
}
