/*
©AngelaMos | 2026
root_test.go

Tests for reading below the scan root, and for what cannot be read

Whoever controls the scanned system can put a pipe, a device, a link or a huge
file in the place of a config file. No scan may hang or leave the tree.

Tests:
  Links stay inside the tree, even if they form a loop
  Pipes, devices, oversized and forbidden files are recorded, missing ones not
  A link, a pipe or a device that replaced a file is refused
  A checksum covers large programs, up to a limit of its own
  The hostname is that of the scanned system, and each home has one path
  Wildcards find what fits, up to a limit
  A payload behind a very long line or deeply nested quotes is found

Connects to:
  root.go - the code under test
  envfile_test.go, pam_test.go - use assertSkipped() as well
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const scanDeadline = 3 * time.Second

func scanBeforeDeadline(
	t *testing.T, s Scanner, tree string,
) []types.Finding {
	t.Helper()
	done := make(chan []types.Finding, 1)
	go func() { done <- scanTree(t, s, tree) }()

	select {
	case findings := <-done:
		return findings
	case <-time.After(scanDeadline):
		t.Fatalf("scan still running after %s", scanDeadline)
		return nil
	}
}

func assertSkipped(
	t *testing.T, root *Root, want ...types.SkippedPath,
) {
	t.Helper()
	if got := root.Skipped(); !slices.Equal(got, want) {
		t.Errorf("skipped = %+v, want %+v", got, want)
	}
}

func TestRoot_NothingToReadIsNotSkipped(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/etc/hostname", "target\n")
	plantLink(t, tree, "/etc/dangling", "/opt/missing")
	plantLink(t, tree, "/etc/directory", "/etc")
	plantLink(t, tree, "/etc/masked", os.DevNull)

	root := openRoot(t, tree)
	for _, path := range []string{
		"/missing", "/etc/hostname/below-a-file",
		"/etc/dangling", "/etc/directory", "/etc/masked",
	} {
		if lines := root.ReadLines(path); lines != nil {
			t.Errorf("ReadLines(%s) = %q", path, lines)
		}
		if files := root.ListFiles(path + "/x"); files != nil {
			t.Errorf("ListFiles(%s/x) = %q", path, files)
		}
	}
	assertSkipped(t, root)
}

func TestRoot_NullDeviceIsAnEmptyFile(t *testing.T) {
	root := openRoot(t, "/")

	if lines := root.ReadLines(os.DevNull); lines != nil {
		t.Errorf("ReadLines = %q, want nothing", lines)
	}
	if root.IsWorldWritable(os.DevNull) {
		t.Error("the null device counts as a world-writable file")
	}
	assertSkipped(t, root)
}

func TestRoot_DeviceIsSkipped(t *testing.T) {
	root := openRoot(t, "/")

	if lines := root.ReadLines("/dev/zero"); lines != nil {
		t.Errorf("read %d lines from a device", len(lines))
	}
	assertSkipped(t, root, types.SkippedPath{
		Path: "/dev/zero", Reason: errNotRegular.Error(),
	})
}

func TestRoot_KernelFileWithoutASizeIsNotRead(t *testing.T) {
	root := openRoot(t, "/proc/self")

	for _, line := range root.ReadLines("/environ") {
		if line != "" {
			t.Fatal("read past the size the file reports")
		}
	}
}

func TestRoot_NamedPipeIsSkipped(t *testing.T) {
	tree := t.TempDir()
	pipe := plantParent(t, tree, "/home/a/.bashrc")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pipe, 0o666); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	root := openRoot(t, tree)
	root.ReadLines("/home/a/.bashrc")
	if root.IsWorldWritable("/home/a/.bashrc") {
		t.Error("a pipe counts as a world-writable file")
	}
	assertSkipped(t, root, types.SkippedPath{
		Path: "/home/a/.bashrc", Reason: errNotRegular.Error(),
	})
}

func TestOpenRegular_RefusesWhatReplacedAFile(t *testing.T) {
	dir := t.TempDir()
	plantFile(t, dir, "/file", "")
	plantLink(t, dir, "/link", "file")
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		filepath.Join(dir, "link"), pipe, "/dev/zero",
	} {
		opened := make(chan error, 1)
		go func() {
			_, _, err := openRegular(path)
			opened <- err
		}()

		select {
		case err := <-opened:
			if err == nil {
				t.Errorf("%s was opened", path)
			}
		case <-time.After(scanDeadline):
			t.Errorf("opening %s blocks", path)
		}
	}
}

func TestRoot_OversizedFileIsReadInPart(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/home/a/.bashrc", downloadExec+"\n")
	if err := os.Truncate(
		filepath.Join(tree, "home/a/.bashrc"), maxFileSize+1,
	); err != nil {
		t.Fatal(err)
	}

	root := openRoot(t, tree)
	lines := root.ReadLines("/home/a/.bashrc")
	if lines[0] != downloadExec {
		t.Errorf("first line = %q", lines[0])
	}
	if size := len(strings.Join(lines, "\n")); size != maxFileSize {
		t.Errorf("read %d bytes, want %d", size, maxFileSize)
	}
	assertSkipped(t, root, types.SkippedPath{
		Path:   "/home/a/.bashrc",
		Reason: errTooLarge(maxFileSize).Error(),
	})
}

func TestRoot_Checksum(t *testing.T) {
	const program = "/usr/lib/systemd/system-generators/app"

	tree := t.TempDir()
	plantFile(t, tree, "/etc/rc.local", "hello\n")
	plantLink(t, tree, "/etc/masked", os.DevNull)
	plantFile(t, tree, program, elfMagic)
	resize := func(size int64) {
		if err := os.Truncate(
			filepath.Join(tree, program), size,
		); err != nil {
			t.Fatal(err)
		}
	}

	root := openRoot(t, tree)
	for path, want := range map[string]string{
		"/etc/rc.local": "5891b5b522d5df086d0ff0b110fbd9d2",
		"/etc/masked":   "",
		"/etc/missing":  "",
	} {
		if got := root.Checksum(path); got != want {
			t.Errorf("Checksum(%s) = %q, want %q", path, got, want)
		}
	}

	resize(maxFileSize + 1)
	scanned := root.Checksum(program)
	assertSkipped(t, root)

	resize(maxHashedSize + 1)
	if root.Checksum(program) == scanned {
		t.Error("two different programs have the same checksum")
	}
	assertSkipped(t, root, types.SkippedPath{
		Path: program, Reason: errTooLarge(maxHashedSize).Error(),
	})
}

func TestRoot_PermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every location")
	}

	tree := t.TempDir()
	plantFile(t, tree, "/etc/crontab", "")
	plantFile(t, tree, "/home/a/.bashrc", downloadExec)
	plantLink(t, tree, "/etc/profile", "/home/a/.bashrc")
	for _, path := range []string{"etc/crontab", "home/a"} {
		full := filepath.Join(tree, path)
		if err := os.Chmod(full, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(full, 0o700); err != nil { //nolint:gosec
				t.Error(err)
			}
		})
	}

	root := openRoot(t, tree)
	root.ReadLines("/etc/crontab")
	root.ReadLines("/etc/profile")
	root.ReadLines("/home/a/.zshrc")
	root.ListFiles("/home/a/.config/autostart")
	root.FindUserDirs()

	denied := syscall.EACCES.Error()
	assertSkipped(
		t, root,
		types.SkippedPath{Path: "/etc/crontab", Reason: denied},
		types.SkippedPath{Path: "/home/a", Reason: denied},
	)
}

func TestRoot_LinkLoopIsSkipped(t *testing.T) {
	tree := t.TempDir()
	plantLink(t, tree, "/etc/crontab", "crontab")

	root := openRoot(t, tree)
	root.ReadLines("/etc/crontab")
	assertSkipped(t, root, types.SkippedPath{
		Path: "/etc/crontab", Reason: syscall.ELOOP.Error(),
	})
}

func TestRoot_OpenedThroughALink(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/etc/hostname", "target")
	plantLink(t, tree, "/etc/parent", "../../etc/hostname")
	link := filepath.Join(t.TempDir(), "mount")
	if err := os.Symlink(tree, link); err != nil {
		t.Fatal(err)
	}

	root := openRoot(t, link)
	for _, path := range []string{"/etc/hostname", "/etc/parent"} {
		lines := root.ReadLines(path)
		if !slices.Equal(lines, []string{"target"}) {
			t.Errorf("ReadLines(%s) = %q", path, lines)
		}
	}
}

func TestRoot_HostnameOfTheScannedSystem(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "name in the file",
			files: map[string]string{"/etc/hostname": "target\n"},
			want:  "target",
		},
		{
			name: "comment above the name",
			files: map[string]string{
				"/etc/hostname": "# set by the installer\n\n target \n",
			},
			want: "target",
		},
		{
			name:  "empty file",
			files: map[string]string{"/etc/hostname": "\n"},
			want:  unknownHostname,
		},
		{
			name: "no file",
			want: unknownHostname,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			for path, content := range tt.files {
				plantFile(t, tree, path, content)
			}

			if got := openRoot(t, tree).Hostname(); got != tt.want {
				t.Errorf("hostname = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRoot_HostnameOfTheRunningSystem(t *testing.T) {
	want, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{"/", "//", "/."} {
		if got := openRoot(t, dir).Hostname(); got != want {
			t.Errorf("hostname of %s = %q, want %q", dir, got, want)
		}
	}
}

func TestRoot_Glob(t *testing.T) {
	tree := t.TempDir()
	for _, path := range []string{
		"/etc/default/app", "/etc/default/app1",
		"/etc/default/.app", "/etc/default/[x", "/etc/a/env",
		"/etc/b/env", "/etc/b/other", "/srv/conf/app.env",
	} {
		plantFile(t, tree, path, "")
	}
	plantLink(t, tree, "/etc/conf", "/srv/conf")

	for pattern, want := range map[string][]string{
		"/etc/default/app":   {"/etc/default/app"},
		"etc//default/app1/": {"/etc/default/app1"},
		"/etc/default/app*": {
			"/etc/default/app", "/etc/default/app1",
		},
		"/etc/default/ap?":     {"/etc/default/app"},
		"/etc/*/env":           {"/etc/a/env", "/etc/b/env"},
		"/e*/a/env":            {"/etc/a/env"},
		"/etc/conf/*.env":      {"/etc/conf/app.env"},
		"/etc/a/../b/o*":       {"/etc/a/../b/other"},
		`/etc/default/a\pp`:    {"/etc/default/app"},
		"/etc/default/[x*":     {"/etc/default/[x"},
		`/etc/default/\[x`:     {"/etc/default/[x"},
		"/etc/default/ap[!q]1": {"/etc/default/app1"},
		"/etc/default/app[[:alnum:]]": {
			"/etc/default/app", "/etc/default/app1",
		},
		"/etc/default/app/*": nil,
		"/etc/missing":       nil,
		"/etc/missing/*":     nil,
	} {
		t.Run(pattern, func(t *testing.T) {
			root := openRoot(t, tree)
			if got := root.Glob(pattern); !slices.Equal(got, want) {
				t.Errorf("paths = %q, want %q", got, want)
			}
			assertSkipped(t, root)
		})
	}
}

func TestRoot_GlobStopsAtALimit(t *testing.T) {
	tree := t.TempDir()
	for i := range maxGlobMatches + 1 {
		plantFile(t, tree, fmt.Sprintf("/srv/%04d/env", i), "")
	}

	root := openRoot(t, tree)
	if got := len(root.Glob("/srv/*/env")); got != maxGlobMatches {
		t.Errorf("found %d paths, want %d", got, maxGlobMatches)
	}
	assertSkipped(t, root, types.SkippedPath{
		Path: "/srv/*/env", Reason: errGlobMatches.Error(),
	})
}

func TestRoot_HomesKeepTheirUsualPath(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/home/b/.bashrc", "")
	plantFile(t, tree, "/root/.bashrc", "")
	plantFile(t, tree, "/var/lib/svc/data", "")
	plantFile(
		t, tree, "/etc/passwd",
		"b:x:1001:1001::/home/b:/bin/bash\n"+
			"svc:x:104:110::/var/lib/svc:/bin/sh\n"+
			"nobody:x:65534:65534::/nonexistent:/bin/false\n",
	)
	plantLink(t, tree, "/home/a/x", "/home/b")
	plantLink(t, tree, "/home/a/y", "/root")
	plantLink(t, tree, "/home/a/z", "/var/lib/svc")

	got := openRoot(t, tree).FindUserDirs()
	want := []string{"/home/a", "/home/b", "/root", "/var/lib/svc"}
	if !slices.Equal(got, want) {
		t.Errorf("homes = %q, want %q", got, want)
	}
}

func TestScan_PayloadAfterALongLine(t *testing.T) {
	padding := "#" + strings.Repeat("A", 70_000) + "\n"

	tests := []struct {
		scanner Scanner
		path    string
		payload string
		want    string
	}{
		{
			scanner: &CronScanner{},
			path:    "/etc/cron.d/x",
			payload: "* * * * * root " + downloadExec,
			want: "HIGH Suspicious cron entry: " +
				"download-and-execute chain",
		},
		{
			scanner: &SystemdScanner{},
			path:    "/etc/systemd/system/x.service",
			payload: "ExecStart=/tmp/.hidden/beacon",
			want: "MEDIUM Suspicious ExecStart: " +
				"temporary directory reference",
		},
		{
			scanner: &ProfileScanner{},
			path:    "/home/a/.bashrc",
			payload: "export LD_PRELOAD=/dev/shm/.evil.so",
			want:    "CRITICAL LD_PRELOAD manipulation",
		},
		{
			scanner: &PreloadScanner{},
			path:    "/etc/ld.so.preload",
			payload: "/dev/shm/.evil.so",
			want:    "CRITICAL Library in ld.so.preload",
		},
		{
			scanner: &SSHScanner{},
			path:    "/root/.ssh/authorized_keys",
			payload: `command="/tmp/.b" ssh-ed25519 AAAA a@b`,
			want:    "HIGH Forced command in authorized_keys",
		},
		{
			scanner: &PAMScanner{},
			path:    "/etc/pam.d/sshd",
			payload: "auth sufficient pam_permit.so",
			want: "HIGH pam_permit.so in auth context " +
				"(accepts any credential)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, tt.path, padding+tt.payload+"\n")

			assertTitles(t, scanTree(t, tt.scanner, tree), tt.want)
		})
	}
}

func TestScan_NamedPipeInAHome(t *testing.T) {
	tests := []struct {
		scanner Scanner
		path    string
		want    []string
	}{
		{&ProfileScanner{}, "/home/a/.bashrc", nil},
		{&CompletionScanner{}, "/home/a/.bash_completion", nil},
		{&SSHScanner{}, "/home/a/.ssh/authorized_keys2", nil},
		{
			&SSHScanner{}, "/home/a/.ssh/rc",
			[]string{"MEDIUM SSH rc script detected"},
		},
		{
			&XDGScanner{},
			"/home/a/.config/autostart/x.desktop", nil,
		},
		{
			&SystemdScanner{},
			"/home/a/.config/systemd/user/x.service", nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			tree := t.TempDir()
			pipe := plantParent(t, tree, tt.path)
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				t.Fatal(err)
			}

			assertTitles(
				t, scanBeforeDeadline(t, tt.scanner, tree),
				tt.want...,
			)
		})
	}
}

func TestScan_DeeplyNestedQuotes(t *testing.T) {
	const depth = 13

	escapes := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	line := strings.Repeat("alias a=b ", 400)
	for range depth {
		line = `a="` + escapes.Replace(line) + `"`
	}

	tree := t.TempDir()
	plantFile(
		t, tree, "/home/a/.bashrc", line+"\n"+downloadExec+"\n",
	)
	assertTitles(
		t, scanBeforeDeadline(t, &ProfileScanner{}, tree),
		"HIGH download-and-execute chain",
	)
}

func TestScan_LinksStayInsideTheTree(t *testing.T) {
	const (
		job     = "/opt/.hidden/job"
		payload = "* * * * * root " + downloadExec + "\n"
		found   = "HIGH Suspicious cron entry: " +
			"download-and-execute chain"
	)

	host := t.TempDir()
	plantFile(t, host, "/host-only", payload)

	tests := []struct {
		name  string
		links map[string]string
		want  []string
	}{
		{
			name:  "absolute link",
			links: map[string]string{"/etc/cron.d/x": job},
			want:  []string{found},
		},
		{
			name: "relative link",
			links: map[string]string{
				"/etc/cron.d/x": "../../opt/.hidden/job",
			},
			want: []string{found},
		},
		{
			name: "more parent steps than there are directories",
			links: map[string]string{
				"/etc/cron.d/x": "../../../../../../../.." + job,
			},
			want: []string{found},
		},
		{
			name: "link to a directory in the middle of the path",
			links: map[string]string{
				"/etc/cron.d": "/srv/cron", "/srv/cron/x": job,
			},
			want: []string{found},
		},
		{
			name: "chain of links",
			links: map[string]string{
				"/etc/cron.d/x": "/srv/a", "/srv/a": "b", "/srv/b": job,
			},
			want: []string{found},
		},
		{
			name: "file that exists on the scanning host only",
			links: map[string]string{
				"/etc/cron.d/x": filepath.Join(host, "host-only"),
			},
		},
		{
			name: "loop",
			links: map[string]string{
				"/etc/cron.d/x": "/etc/cron.d/y",
				"/etc/cron.d/y": "/etc/cron.d/x",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, job, payload)
			for path, target := range tt.links {
				plantLink(t, tree, path, target)
			}

			assertTitles(
				t, scanBeforeDeadline(t, &CronScanner{}, tree),
				tt.want...,
			)
		})
	}
}
