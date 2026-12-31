/*
©AngelaMos | 2026
ssh_test.go

Tests for the SSH scanner

Tests:
  A plain key is listed with its fingerprint
  A key with a command or environment option is rated high, in any spelling
  Dangerous sshd_config options are found with =, quotes, tabs or a comment
  Safe settings, such as AuthorizedKeysFile none, give no finding
  authorized_keys2, sshd_config.d and ~/.ssh/rc are read as well

Connects to:
  ssh.go - the code under test
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import (
	"fmt"
	"slices"
	"testing"
)

func TestSSHScanner_CleanKeys(t *testing.T) {
	assertFixture(
		t, &SSHScanner{}, "/root/.ssh/authorized_keys",
		"ssh/clean-authorized-keys",
		"INFO SSH key authorized for login",
		"INFO SSH key authorized for login",
	)
}

func TestSSHScanner_AuthorizedKeys(t *testing.T) {
	const (
		key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA" +
			"IOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		fingerprint = "ssh-ed25519 " +
			"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
		login   = "INFO SSH key authorized for login: "
		command = "HIGH Forced command in authorized_keys: "
		env     = "HIGH Environment override in authorized_keys: "
	)

	tests := []struct {
		name string
		line string
		want []string
	}{
		{
			name: "plain key",
			line: key + " admin@deploy",
			want: []string{login + fingerprint + " admin@deploy"},
		},
		{
			name: "key with a source address",
			line: `from="192.0.2.0/24" ` + key,
			want: []string{
				login + `from="192.0.2.0/24" ` + fingerprint,
			},
		},
		{
			name: "forced command",
			line: `command="/tmp/.b" ` + key,
			want: []string{command + `command="/tmp/.b" ` + key},
		},
		{
			name: "option names in other spellings",
			line: `COMMAND="/tmp/.b",Environment="A=b" ` + key,
			want: []string{
				command + `COMMAND="/tmp/.b",Environment="A=b" ` + key,
				env + `COMMAND="/tmp/.b",Environment="A=b" ` + key,
			},
		},
		{
			name: "commented out",
			line: "# " + key,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, "/root/.ssh/authorized_keys", tt.line+"\n",
			)

			var got []string
			for _, f := range scanTree(t, &SSHScanner{}, tree) {
				got = append(got, fmt.Sprintf(
					"%s %s: %s", f.Severity.Label(), f.Title, f.Evidence,
				))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSSHScanner_SSHDOptions(t *testing.T) {
	const (
		rootLogin = "MEDIUM PermitRootLogin enabled"
		keysFile  = "HIGH Non-standard AuthorizedKeysFile path"
		keysCmd   = "AuthorizedKeysCommand supplies login keys"
	)

	tests := []struct {
		want  []string
		lines []string
	}{
		{
			want: []string{rootLogin},
			lines: []string{
				"PermitRootLogin yes",
				"permitrootlogin\tYES",
				"PermitRootLogin=yes",
				`PermitRootLogin = "yes"`,
				`"PermitRootLogin" 'yes' # no`,
			},
		},
		{
			want: []string{keysFile},
			lines: []string{
				"AuthorizedKeysFile /opt/.keys/%u",
				"AuthorizedKeysFile=/opt/.keys/%u",
				`AuthorizedKeysFile .ssh/authorized_keys "/opt/k"`,
				"AuthorizedKeysFile /dev/shm/.ssh/authorized_keys",
				"AuthorizedKeysFile .ssh/authorized_keys_evil",
				"AuthorizedKeysFile ~/.ssh/authorized_keys",
			},
		},
		{
			want:  []string{"MEDIUM " + keysCmd},
			lines: []string{"AuthorizedKeysCommand /opt/.keys/cmd %u"},
		},
		{
			want: []string{"HIGH " + keysCmd},
			lines: []string{
				`AuthorizedKeysCommand="/dev/shm/.keys/cmd" %u`,
			},
		},
		{
			lines: []string{
				"",
				"PermitRootLogin",
				"PermitRootLogin no # yes was the old value",
				"PermitRootLogin prohibit-password",
				"#PermitRootLogin yes",
				"AuthorizedKeysFile none",
				"AuthorizedKeysFile .ssh/authorized_keys # /opt/k",
				"AuthorizedKeysFile .ssh/authorized_keys " +
					".ssh/authorized_keys2",
				"AuthorizedKeysFile %h/.ssh/authorized_keys",
				"AuthorizedKeysFile /home/%u/.ssh/authorized_keys",
				"AuthorizedKeysCommand none",
				"AuthorizedKeysCommandUser root",
			},
		},
	}

	for _, tt := range tests {
		for _, line := range tt.lines {
			t.Run(line, func(t *testing.T) {
				tree := t.TempDir()
				plantFile(t, tree, "/etc/ssh/sshd_config", line+"\n")

				assertTitles(
					t, scanTree(t, &SSHScanner{}, tree), tt.want...,
				)
			})
		}
	}
}

func TestSSHScanner_CommandKeys(t *testing.T) {
	for _, path := range []string{
		"/root/.ssh/authorized_keys",
		"/home/a/.ssh/authorized_keys2",
	} {
		t.Run(path, func(t *testing.T) {
			assertFixture(
				t, &SSHScanner{}, path,
				"ssh/command-authorized-keys",
				"HIGH Forced command in authorized_keys",
				"HIGH Environment override in authorized_keys",
				"INFO SSH key authorized for login",
			)
		})
	}
}

func TestSSHScanner_LoginScript(t *testing.T) {
	tree := t.TempDir()
	plantFile(t, tree, "/home/a/.ssh/rc", downloadExec+"\n")

	assertTitles(
		t, scanTree(t, &SSHScanner{}, tree),
		"MEDIUM SSH rc script detected",
		"HIGH download-and-execute chain",
	)
}

func TestSSHScanner_SSHDConfigDangerous(t *testing.T) {
	for _, path := range []string{
		"/etc/ssh/sshd_config",
		"/etc/ssh/sshd_config.d/x.conf",
	} {
		t.Run(path, func(t *testing.T) {
			assertFixture(
				t, &SSHScanner{}, path, "ssh/sshd_config-dangerous",
				"MEDIUM PermitRootLogin enabled",
				"HIGH Non-standard AuthorizedKeysFile path",
			)
		})
	}
}

func TestSSHScanner_SSHDConfigClean(t *testing.T) {
	assertFixture(
		t, &SSHScanner{}, "/etc/ssh/sshd_config",
		"ssh/sshd_config-clean",
	)
}
