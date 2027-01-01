/*
©AngelaMos | 2026
envfile_test.go

Tests for finding the environment files that units name

assertEnvironmentFiles plants LD_PRELOAD in files that fit and in files that
do not. The paths of the findings then show which ones were read.

Tests:
  Wildcards and specifiers lead to the files that fit, and to no others
  A directory specifier is tried for the system and for the homes
  An unknown directory, or a unit with over 100 names, is recorded as skipped
  No comment, backslash or carriage return hides a setting
  A file that is named a thousand times is read once

Connects to:
  envfile.go, systemd.go - the code under test
  root_test.go - has assertSkipped() and scanBeforeDeadline()
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	preloadSetting = "LD_PRELOAD=/usr/lib/.x.so\n"
	preloadFinding = "CRITICAL LD_PRELOAD manipulation"
	appUnit        = "/etc/systemd/system/app.service"
)

func assertEnvironmentFiles(
	t *testing.T, unit, value string, read, unread []string,
) {
	t.Helper()
	tree := t.TempDir()
	plantFile(t, tree, "/home/a/.bashrc", "")
	plantFile(
		t, tree, unit, "[Service]\nEnvironmentFile="+value+"\n",
	)
	for _, path := range slices.Concat(read, unread) {
		plantFile(t, tree, path, preloadSetting)
	}

	root := openRoot(t, tree)
	var got []string
	for _, f := range (&SystemdScanner{}).Scan(root) {
		got = append(got, f.Path)
	}
	if !slices.Equal(got, read) {
		t.Errorf("findings in %q, want %q", got, read)
	}
	assertSkipped(t, root)
}

func TestSystemdScanner_EnvironmentFileNames(t *testing.T) {
	const (
		system   = "/etc/systemd/system/"
		template = system + "app@.service"
		instance = system + "app@web.service"
	)

	tests := []struct {
		unit   string
		value  string
		read   []string
		unread []string
	}{
		{
			unit:   appUnit,
			value:  "/etc/default/app",
			read:   []string{"/etc/default/app"},
			unread: []string{"/etc/default/app1"},
		},
		{
			unit:  appUnit,
			value: "-/etc/default/app \t",
			read:  []string{"/etc/default/app"},
		},
		{
			unit:   appUnit,
			value:  "-/etc/default/app*",
			read:   []string{"/etc/default/app1", "/etc/default/app2"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:  appUnit,
			value: "/etc/*/env",
			read:  []string{"/etc/a/env", "/etc/b/env"},
		},
		{
			unit:   appUnit,
			value:  "/etc/default/%N",
			read:   []string{"/etc/default/app"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:   appUnit,
			value:  "/etc/default/%n",
			read:   []string{"/etc/default/app.service"},
			unread: []string{"/etc/default/app"},
		},
		{
			unit:   instance,
			value:  "/etc/default/%p-%i",
			read:   []string{"/etc/default/app-web"},
			unread: []string{"/etc/default/app-x", "/etc/default/x-web"},
		},
		{
			unit:   template,
			value:  "-/etc/default/app-%i",
			read:   []string{"/etc/default/app-db", "/etc/default/app-web"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:   template,
			value:  "/etc/default/%N",
			read:   []string{"/etc/default/app@web"},
			unread: []string{"/etc/default/app"},
		},
		{
			unit:   system + "my-app.service",
			value:  "/etc/default/%j",
			read:   []string{"/etc/default/app"},
			unread: []string{"/etc/default/my-app"},
		},
		{
			unit:   system + "my-app@srv-db.service",
			value:  "/etc/%P/%J/%I/env",
			read:   []string{"/etc/my/app/app/srv/db/env"},
			unread: []string{"/etc/my-app/app/srv-db/env"},
		},
		{
			unit:   system + `my\x2dapp.service`,
			value:  "/etc/default/%P",
			read:   []string{"/etc/default/my-app"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:   system + `my-web\x2dapp.service`,
			value:  "/etc/default/%J",
			read:   []string{"/etc/default/web-app"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:  template,
			value: "/etc/default/app-%I",
			read:  []string{"/etc/default/app-web"},
		},
		{
			unit:   system + "app.service.d/x.conf",
			value:  "/etc/default/%N",
			read:   []string{"/etc/default/app"},
			unread: []string{"/etc/default/x"},
		},
		{
			unit:   system + "app-.service.d/x.conf",
			value:  "/etc/default/%N",
			read:   []string{"/etc/default/app-web"},
			unread: []string{"/etc/default/other"},
		},
		{
			unit:  system + "service.d/x.conf",
			value: "/etc/default/%n",
			read:  []string{"/etc/default/app.service"},
		},
		{
			unit:   appUnit,
			value:  "/etc/default/app-%H",
			read:   []string{"/etc/default/app-host1"},
			unread: []string{"/etc/default/app"},
		},
		{
			unit:   appUnit,
			value:  "/etc/default/100%%",
			read:   []string{"/etc/default/100%"},
			unread: []string{"/etc/default/100x"},
		},
		{
			unit:   appUnit,
			value:  "etc/default/app",
			unread: []string{"/etc/default/app"},
		},
		{
			unit:   appUnit,
			value:  "/etc/default/" + strings.Repeat("*", maxPathLength),
			unread: []string{"/etc/default/app"},
		},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s %.30s", tt.unit, tt.value), func(
			t *testing.T,
		) {
			assertEnvironmentFiles(
				t, tt.unit, tt.value, tt.read, tt.unread,
			)
		})
	}
}

func TestSystemdScanner_EnvironmentFileDirectories(t *testing.T) {
	for specifier, dirs := range map[string][]string{
		"%C": {"/var/cache", "/home/a/.cache"},
		"%D": {"/usr/share", "/home/a/.local/share"},
		"%E": {"/etc", "/home/a/.config"},
		"%L": {"/var/log", "/home/a/.local/state/log"},
		"%S": {"/var/lib", "/home/a/.local/state"},
		"%T": {"/tmp"},
		"%V": {"/var/tmp"},
		"%h": {"/home/a", "/root"},
		"%t": {"/run", "/run/user/1000"},
	} {
		t.Run(specifier, func(t *testing.T) {
			var read []string
			for _, dir := range dirs {
				read = append(read, dir+"/x/app.env")
			}
			assertEnvironmentFiles(
				t, "/etc/systemd/user/app.service",
				"-"+specifier+"/x/%N.env", read, nil,
			)
		})
	}
}

func TestSystemdScanner_EnvironmentFileInUnknownDirectory(
	t *testing.T,
) {
	unknown := types.SkippedPath{
		Path: appUnit, Reason: errUnknownDir.Error(),
	}

	for value, want := range map[string][]types.SkippedPath{
		"%d/app.env": {unknown},
		"-%Y/.env":   {unknown},
		"%":          nil,
	} {
		t.Run(value, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, appUnit,
				"[Service]\nEnvironmentFile="+value+"\n",
			)
			root := openRoot(t, tree)

			assertTitles(t, (&SystemdScanner{}).Scan(root))
			assertSkipped(t, root, want...)
		})
	}
}

func TestSystemdScanner_EnvironmentFileSyntax(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "value on the next line",
			content: "LD_PRELOAD=\\\n/usr/lib/.x.so\n",
			want:    []string{preloadFinding},
		},
		{
			name:    "setting after a carriage return",
			content: "# note\r" + preloadSetting,
			want:    []string{preloadFinding},
		},
		{
			name:    "setting after a comment with a backslash",
			content: "; note \\\n" + preloadSetting,
			want:    []string{preloadFinding},
		},
		{
			name:    "setting after a value cut off by a comment",
			content: "A=b\\\n# note\n" + preloadSetting,
			want:    []string{preloadFinding},
		},
		{
			name:    "comments",
			content: "# " + preloadSetting + ";" + preloadSetting,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, appUnit,
				"[Service]\nEnvironmentFile=/etc/default/app\n",
			)
			plantFile(t, tree, "/etc/default/app", tt.content)

			assertTitles(
				t, scanTree(t, &SystemdScanner{}, tree), tt.want...,
			)
		})
	}
}

func TestSystemdScanner_OneEnvironmentFileInManyLines(
	t *testing.T,
) {
	tree := t.TempDir()
	for i := range 20 {
		plantFile(
			t, tree, fmt.Sprintf("/etc/systemd/system/%d.service", i),
			strings.Repeat("EnvironmentFile=/etc/default/app\n", 50),
		)
	}
	plantFile(
		t, tree, "/etc/default/app",
		strings.Repeat("A=b\n", 2_000)+preloadSetting,
	)

	assertTitles(
		t, scanBeforeDeadline(t, &SystemdScanner{}, tree),
		preloadFinding,
	)
}

func TestSystemdScanner_MoreEnvironmentFilesThanAnyRealUnit(
	t *testing.T,
) {
	var unit strings.Builder
	for i := range maxEnvironmentFiles {
		fmt.Fprintf(&unit, "EnvironmentFile=/etc/default/%d\n", i)
	}
	unit.WriteString("EnvironmentFile=/etc/default/last\n")

	tree := t.TempDir()
	plantFile(t, tree, appUnit, unit.String())
	plantFile(t, tree, "/etc/default/0", preloadSetting)
	plantFile(t, tree, "/etc/default/last", preloadSetting)

	root := openRoot(t, tree)
	assertTitles(t, (&SystemdScanner{}).Scan(root), preloadFinding)
	assertSkipped(t, root, types.SkippedPath{
		Path: appUnit, Reason: errEnvironmentFiles.Error(),
	})
}
