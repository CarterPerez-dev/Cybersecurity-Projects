/*
©AngelaMos | 2026
paths_test.go

Tests: which host paths are sensitive to mount

Tests:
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
