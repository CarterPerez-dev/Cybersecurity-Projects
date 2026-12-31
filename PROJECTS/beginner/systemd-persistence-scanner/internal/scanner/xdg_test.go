/*
©AngelaMos | 2026
xdg_test.go

Tests for the XDG autostart scanner

Tests:
  An ordinary entry gives no finding, and neither does TryExec or Comment
  A download or a program in /tmp behind Exec is found
  Blanks and continued lines do not hide it
  Only .desktop files are read, in /etc/xdg and in a home directory

Connects to:
  xdg.go - the code under test
  udev_test.go - has tempReference
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import "testing"

func TestXDGScanner_CleanDesktop(t *testing.T) {
	assertFixture(
		t, &XDGScanner{}, "/etc/xdg/autostart/terminal.desktop",
		"xdg/clean.desktop",
	)
}

func TestXDGScanner_DesktopSyntax(t *testing.T) {
	const found = "HIGH Suspicious XDG autostart: " +
		"download-and-execute chain"

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "blanks around the equals sign",
			content: "  Exec = sh -c '" + downloadExec + "'\n",
			want:    []string{found},
		},
		{
			name:    "command on a continuation line",
			content: "Exec=sh \\\n# note\n  -c '" + downloadExec + "'\n",
			want:    []string{found},
		},
		{
			name: "command after a line that ends in a backslash",
			content: "Comment=x \\\n" +
				"Exec=sh -c '" + downloadExec + "'\n",
			want: []string{found},
		},
		{
			name: "keys that run nothing",
			content: "Comment=" + downloadExec + "\n" +
				"TryExec=/tmp/x\n#Exec=/tmp/x\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, "/etc/xdg/autostart/x.desktop",
				"[Desktop Entry]\nType=Application\n"+tt.content,
			)

			assertTitles(
				t, scanTree(t, &XDGScanner{}, tree), tt.want...,
			)
		})
	}
}

func TestXDGScanner_SuspiciousDesktop(t *testing.T) {
	for _, path := range []string{
		"/etc/xdg/autostart/update.desktop",
		"/home/a/.config/autostart/update.desktop",
	} {
		t.Run(path, func(t *testing.T) {
			assertFixture(
				t, &XDGScanner{}, path, "xdg/suspicious.desktop",
				"HIGH Suspicious XDG autostart: "+
					"download-and-execute chain",
			)
		})
	}
}

func TestXDGScanner_TmpDirDesktop(t *testing.T) {
	assertFixture(
		t, &XDGScanner{}, "/etc/xdg/autostart/helper.desktop",
		"xdg/tmpdir.desktop",
		"MEDIUM Suspicious XDG autostart: "+tempReference,
	)
}

func TestXDGScanner_ReadsOnlyDesktopFiles(t *testing.T) {
	assertFixture(
		t, &XDGScanner{}, "/etc/xdg/autostart/update.desktop.bak",
		"xdg/suspicious.desktop",
	)
}
