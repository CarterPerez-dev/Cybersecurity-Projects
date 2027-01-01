/*
©AngelaMos | 2026
profile_test.go

Tests for the shell profile scanner

Tests:
  Debian's stock .bashrc gives no finding
  A download is found in every startup and logout file on the lists
  Homes are found in /home, in /etc/passwd and behind links, each one once
  A copy of a profile inside an ordinary home is not read
  An injected .bashrc gives one finding for each of its payloads

Connects to:
  profile.go - the code under test
  root.go - FindUserDirs() finds the homes
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import "testing"

func TestProfileScanner_CleanBashrc(t *testing.T) {
	assertFixture(
		t, &ProfileScanner{}, "/home/a/.bashrc",
		"profiles/clean-bashrc",
	)
}

func TestProfileScanner_EveryStartupFile(t *testing.T) {
	for _, path := range []string{
		"/etc/profile",
		"/etc/profile.local",
		"/etc/profile.d/x.sh",
		"/etc/bashrc",
		"/etc/bash.bashrc",
		"/etc/bash.bashrc.local",
		"/etc/bash.bash_logout",
		"/etc/zshenv",
		"/etc/zprofile",
		"/etc/zshrc",
		"/etc/zlogin",
		"/etc/zlogout",
		"/etc/zsh/zshenv",
		"/etc/zsh/zprofile",
		"/etc/zsh/zshrc",
		"/etc/zsh/zlogin",
		"/etc/zsh/zlogout",
		"/etc/zsh.zshrc.local",
		"/home/a/.profile",
		"/home/a/.alias",
		"/home/a/.bash_aliases",
		"/home/a/.bash_login",
		"/home/a/.bash_logout",
		"/home/a/.bash_profile",
		"/home/a/.bashrc",
		"/home/a/.bashrc.d/x",
		"/home/a/.zshenv",
		"/home/a/.zprofile",
		"/home/a/.zshrc",
		"/home/a/.zlogin",
		"/home/a/.zlogout",
	} {
		t.Run(path, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, path, downloadExec+"\n")

			assertTitles(
				t, scanTree(t, &ProfileScanner{}, tree),
				"HIGH download-and-execute chain",
			)
		})
	}
}

func TestProfileScanner_EveryHomeDirectory(t *testing.T) {
	const account = "svc:x:104:110::/var/lib/svc:/bin/bash\n"

	tests := []struct {
		name  string
		plant func(t *testing.T, tree string)
	}{
		{
			name: "directory in /home",
			plant: func(t *testing.T, tree string) {
				plantFile(t, tree, "/home/a/.bashrc", downloadExec)
			},
		},
		{
			name: "root",
			plant: func(t *testing.T, tree string) {
				plantFile(t, tree, "/root/.bashrc", downloadExec)
			},
		},
		{
			name: "service account from passwd",
			plant: func(t *testing.T, tree string) {
				plantFile(t, tree, "/etc/passwd", account)
				plantFile(
					t, tree, "/var/lib/svc/.bashrc", downloadExec,
				)
			},
		},
		{
			name: "home behind an absolute link",
			plant: func(t *testing.T, tree string) {
				plantLink(t, tree, "/home/a", "/data/a")
				plantFile(t, tree, "/data/a/.bashrc", downloadExec)
			},
		},
		{
			name: "home behind a relative link",
			plant: func(t *testing.T, tree string) {
				plantLink(t, tree, "/home/a", "../data/a")
				plantFile(t, tree, "/data/a/.bashrc", downloadExec)
			},
		},
		{
			name: "domain home below a directory per domain",
			plant: func(t *testing.T, tree string) {
				plantFile(
					t, tree, "/home/CORP/a/.bashrc", downloadExec,
				)
			},
		},
		{
			name: "home listed in passwd and in /home",
			plant: func(t *testing.T, tree string) {
				plantFile(
					t, tree, "/etc/passwd",
					"a:x:1000:1000::/home/a/:/bin/bash\n"+
						"b:x:1001:1001::/data/a:/bin/bash\n"+account,
				)
				plantLink(t, tree, "/home/a", "/data/a")
				plantFile(t, tree, "/data/a/.bashrc", downloadExec)
			},
		},
		{
			name: "copy of a profile inside an ordinary home",
			plant: func(t *testing.T, tree string) {
				plantFile(t, tree, "/home/a/.bashrc", downloadExec)
				plantFile(
					t, tree, "/home/a/dotfiles/.bashrc", downloadExec,
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			tt.plant(t, tree)

			assertTitles(
				t, scanTree(t, &ProfileScanner{}, tree),
				"HIGH download-and-execute chain",
			)
		})
	}
}

func TestProfileScanner_InjectedBashrc(t *testing.T) {
	assertFixture(
		t, &ProfileScanner{}, "/home/a/.bashrc",
		"profiles/injected-bashrc",
		"MEDIUM temporary directory reference",
		"HIGH alias hijacking",
		"CRITICAL LD_PRELOAD manipulation",
		"HIGH download-and-execute chain",
	)
}
