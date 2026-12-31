/*
©AngelaMos | 2026
paths_test.go

Tests: which host paths are sensitive to mount

The first two tests have every path of both lists with its rating, so that a
misspelled entry fails, and one that is lost.

Tests:
  TestDockerSocketPaths - the sockets of all container runtimes
  TestSensitiveHostPaths - all other paths
  TestIsSensitivePath - the root, listed paths, and paths below them
  TestIsSensitivePath_OtherPaths - no path is not the root path
  TestIsDockerSocket - the sockets of Docker, dockershim, and containerd,
and the rootless ones of Docker and Podman
  TestIsDockerSocket_OtherPaths - names that only start like a socket
  TestGetPathInfo_NearestEntry - the most specific listed directory decides
  TestGetPathInfo_TimeZoneFiles - not every file in /etc is a secret
  TestGetPathInfo_ImageStore - Docker keeps images in the directory of
containerd
  TestGetPathInfo_ExposedRuntime - a directory is as dangerous as the
runtime inside it
  TestGetPathInfo_RunDirectoryNames - /var/run and /run are one directory
  TestListedPaths_AreNormalized - an entry the lookup rewrites can never
match

Connects to:
  paths.go - under test
*/

package rules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

func ratings(names map[finding.Severity]string) map[string]finding.Severity {
	rated := map[string]finding.Severity{}
	for severity, list := range names {
		for _, name := range strings.Fields(list) {
			rated[name] = severity
		}
	}
	return rated
}

func listedRatings(
	t *testing.T,
	list map[string]PathInfo,
) map[string]finding.Severity {
	t.Helper()
	rated := map[string]finding.Severity{}
	for path, info := range list {
		rated[path] = info.Severity
		assert.NotEmpty(t, info.Description, path)
	}
	return rated
}

func TestDockerSocketPaths(t *testing.T) {
	want := ratings(map[finding.Severity]string{
		finding.SeverityCritical: `
			/run/docker.sock /run/docker /run/user/1000/docker.sock
			/run/dockershim.sock /run/cri-dockerd.sock
			/run/containerd/containerd.sock /run/crio/crio.sock
			/run/podman/podman.sock /run/user/1000/podman/podman.sock`,
	})
	assert.Equal(t, want, listedRatings(t, DockerSocketPaths))
}

func TestSensitiveHostPaths(t *testing.T) {
	want := ratings(map[finding.Severity]string{
		finding.SeverityCritical: `
			/ /root /dev /proc /sys /etc

			/etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/pam.d
			/etc/security /etc/ssh /etc/ssl /etc/pki
			/root/.ssh /root/.aws /root/.config/gcloud /root/.azure
			/root/.kube /root/.gnupg /root/.vault-token /root/.netrc
			/root/.git-credentials

			/proc/1 /proc/sys /proc/sysrq-trigger /proc/kcore
			/sys/kernel /sys/kernel/debug
			/dev/mem /dev/kmem /dev/sda /dev/sdb /dev/nvme0n1 /dev/disk
			/dev/mapper /dev/dm-0 /dev/kvm

			/var/lib/docker /var/lib/docker/volumes
			/var/lib/docker/containers /var/lib/docker/overlay2
			/var/lib/containerd /var/lib/crio /var/lib/containers

			/etc/kubernetes /etc/kubernetes/pki /etc/kubernetes/manifests
			/etc/kubernetes/admin.conf /etc/kubernetes/kubelet.conf
			/etc/kubernetes/controller-manager.conf
			/etc/kubernetes/scheduler.conf
			/var/lib/kubelet /var/lib/kubelet/pods /var/lib/kubelet/pki
			/var/lib/kubelet/kubeconfig /var/lib/etcd /var/lib/k0s
			/var/lib/rancher /var/lib/rancher/k3s /var/snap/microk8s

			/run/secrets /run/secrets/kubernetes.io
			/run/secrets/kubernetes.io/serviceaccount /run/secrets/istio
			/run/secrets-store-csi-providers
			/etc/vault.d /var/lib/vault /opt/vault
			/etc/conjur /var/lib/conjur

			/home/runner /home/runner/.credentials /opt/actions-runner
			/home/gitlab-runner /etc/gitlab-runner /opt/gitlab-runner
			/var/lib/jenkins /var/jenkins_home /var/lib/buildkite-agent
			/var/lib/circleci /opt/circleci

			/etc/amazon /var/lib/amazon /var/lib/amazon/ssm /opt/aws
			/opt/aws/ssm /snap/amazon-ssm-agent
			/etc/google /var/lib/google /var/lib/google-guest-agent
			/opt/google /opt/google-cloud-sdk
			/etc/azure /var/lib/waagent /opt/microsoft /opt/azure

			/etc/istio /var/lib/istio /etc/linkerd /var/lib/linkerd
			/etc/consul /var/lib/consul /opt/consul`,

		finding.SeverityHigh: `
			/home /boot /usr /bin /sbin /lib /lib32 /lib64
			/usr/bin /usr/sbin /usr/lib /usr/lib64 /usr/local
			/boot/grub /boot/efi /swap.img /swapfile
			/lib/modules /usr/lib/modules /lib/firmware /usr/lib/firmware

			/etc/passwd /etc/group /etc/audit /etc/selinux /etc/apparmor
			/etc/apparmor.d /etc/systemd /etc/init.d /etc/rc.d /etc/crontab
			/etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly
			/etc/cron.monthly
			/root/.docker /root/.npmrc /root/.pypirc /root/.gem

			/proc/kmsg /proc/kallsyms /proc/modules
			/sys/fs/cgroup /sys/fs/bpf /sys/fs/selinux /sys/class /sys/block
			/sys/kernel/security/apparmor
			/dev/loop-control /dev/console /dev/fuse

			/run/systemd /var/lib/systemd /usr/lib/systemd
			/var/log/audit /var/log/audit/audit.log /var/log/journal
			/var/log/kern.log /var/log/auth.log

			/etc/docker /etc/containerd /etc/crio /etc/containers
			/var/lib/docker/image /var/lib/docker/network
			/var/lib/kubelet/config.yaml /home/runner/work
			/etc/cni /var/lib/cni /opt/cni /var/lib/calico
			/etc/envoy /var/lib/envoy

			/etc/datadog-agent /var/lib/datadog-agent /opt/datadog-agent
			/etc/newrelic /etc/grafana /var/lib/grafana
			/etc/elasticsearch /var/lib/elasticsearch
			/var/lib/splunk /opt/splunk /opt/splunkforwarder
			/var/lib/mysql /var/lib/postgresql /var/lib/mongodb
			/var/lib/redis /mnt/wsl`,

		finding.SeverityMedium: `
			/var /run /tmp /var/tmp /mnt /media /dev/tty /root/.gitconfig
			/var/log /var/log/syslog
			/etc/fluent /var/lib/fluent /etc/td-agent /var/log/td-agent
			/etc/fluent-bit /var/lib/fluent-bit /var/lib/newrelic
			/etc/prometheus /var/lib/prometheus /var/log/elasticsearch
			/etc/logstash /var/lib/logstash /etc/jaeger /var/lib/jaeger
			/etc/zipkin /etc/falco /var/lib/falco
			/etc/suricata /var/lib/suricata`,

		finding.SeverityLow: `
			/etc/localtime /etc/timezone
			/dev/null /dev/zero /dev/random /dev/urandom`,
	})
	assert.Equal(t, want, listedRatings(t, SensitiveHostPaths))
}

func TestIsSensitivePath(t *testing.T) {
	for _, path := range []string{
		"/", "/etc", "/etc/", "/etc/ssl/private", "/var/run/docker.sock",
	} {
		assert.True(t, IsSensitivePath(path), path)
	}
}

func TestIsSensitivePath_OtherPaths(t *testing.T) {
	for _, path := range []string{"", " ", "/srv/app", "/etcetera"} {
		assert.False(t, IsSensitivePath(path), "%q", path)
	}
}

func TestIsDockerSocket(t *testing.T) {
	for _, path := range []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/run/../run/docker.sock",
		"/run/docker/plugins/example.sock",
		"/run/dockershim.sock",
		"/var/run/dockershim.sock",
		"/run/containerd/containerd.sock",
		"/run/user/1000/docker.sock",
		"/run/user/1001/docker.sock",
		"/var/run/user/1000/docker.sock",
		"/run/user/1001/podman/podman.sock",
		"/run/user/${UID}/docker.sock",
	} {
		assert.True(t, IsDockerSocket(path), path)

		info, isSensitive := GetPathInfo(path)
		assert.True(t, isSensitive, path)
		assert.Equal(t, finding.SeverityCritical, info.Severity, path)
		assert.NotEmpty(t, info.Description, path)
	}
}

func TestIsDockerSocket_OtherPaths(t *testing.T) {
	for _, path := range []string{
		"",
		"/run",
		"/run/docker-registry-cache",
		"/var/run/dockerfiles",
		"/run/user/1000/pulse",
		"/run/user/1000/docker.sock.d",
	} {
		assert.False(t, IsDockerSocket(path), path)
	}
}

func TestGetPathInfo_NearestEntry(t *testing.T) {
	for path, entry := range map[string]string{
		"/etc/docker/daemon.json":         "/etc/docker",
		"/etc/grafana/grafana.ini":        "/etc/grafana",
		"/etc/motd":                       "/etc",
		"/var/lib/docker/volumes/x/_data": "/var/lib/docker/volumes",
		"/var/lib/docker/image/overlay2":  "/var/lib/docker/image",
		"/var/lib/mysql/data":             "/var/lib/mysql",
		"/var/www/html":                   "/var",
		"/run/dbus/system_bus_socket":     "/run",
		"/var/run/dbus":                   "/run",
		"/sys/fs/cgroup/system.slice":     "/sys/fs/cgroup",
		"/home/runner/work/repo":          "/home/runner/work",
		"/home/me/.ssh":                   "/home",
	} {
		for range 400 {
			info, isSensitive := GetPathInfo(path)
			if !assert.True(t, isSensitive, path) ||
				!assert.Equal(t, SensitiveHostPaths[entry], info, path) ||
				!assert.Equal(t, info.Severity, GetPathSeverity(path)) {
				break
			}
		}
	}
}

func TestGetPathInfo_TimeZoneFiles(t *testing.T) {
	for _, path := range []string{"/etc/localtime", "/etc/timezone"} {
		info, isSensitive := GetPathInfo(path)
		assert.True(t, isSensitive, path)
		assert.Equal(t, finding.SeverityLow, info.Severity, path)
		assert.NotEmpty(t, info.Description, path)
	}
	assert.Equal(t, finding.SeverityCritical, GetPathSeverity("/etc"))
}

func TestGetPathInfo_ImageStore(t *testing.T) {
	for _, path := range []string{
		"/var/lib/containerd",
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs",
	} {
		info, isSensitive := GetPathInfo(path)
		assert.True(t, isSensitive, path)
		assert.Equal(t, finding.SeverityCritical, info.Severity, path)
		assert.Contains(t, info.Description, "Docker 29", path)
	}
}

func TestGetPathInfo_ExposedRuntime(t *testing.T) {
	for _, path := range []string{
		"/run", "/run/", "/var/run", "/run/containerd", "/run/podman",
		"/run/user", "/run/user/1000", "/run/user/1001/podman",
		"/var", "/var/lib",
	} {
		assert.False(t, IsDockerSocket(path), path)
		assert.True(t, IsSensitivePath(path), path)

		info, _ := GetPathInfo(path)
		assert.Equal(t, finding.SeverityCritical, info.Severity, path)
		assert.Contains(t, info.Description, "runtime socket", path)
	}

	for _, path := range []string{"/opt", "/snap", "/home", "/usr/local"} {
		assert.True(t, IsSensitivePath(path), path)
		assert.Less(
			t,
			GetPathSeverity(path),
			finding.SeverityCritical,
			path,
		)
	}
}

func TestGetPathInfo_RunDirectoryNames(t *testing.T) {
	for path := range listedPaths {
		below, isRun := strings.CutPrefix(path, "/run")
		if !isRun {
			continue
		}

		run, isSensitive := GetPathInfo(path)
		varRun, isAlsoSensitive := GetPathInfo("/var/run" + below)
		assert.True(t, isSensitive && isAlsoSensitive, path)
		assert.Equal(t, run, varRun, path)
	}
}

func TestListedPaths_AreNormalized(t *testing.T) {
	for path := range listedPaths {
		assert.Equal(t, path, normalizePath(path))
	}
}
