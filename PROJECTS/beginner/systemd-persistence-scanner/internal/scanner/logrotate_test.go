/*
©AngelaMos | 2026
logrotate_test.go

Tests for the logrotate scanner

Tests:
  An ordinary config gives no finding
  The script of every hook is searched, and logrotate.conf is read too
  A script may begin behind its keyword, an option or an opening brace
  It ends at endscript, even after a backslash or with a brace behind it
  A keyword in a file name, a comment or a script opens no block

Connects to:
  logrotate.go - the code under test
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import "testing"

func TestLogrotateScanner_CleanConfig(t *testing.T) {
	assertFixture(
		t, &LogrotateScanner{}, "/etc/logrotate.d/syslog",
		"logrotate/clean-syslog",
	)
}

func TestLogrotateScanner_MaliciousConfig(t *testing.T) {
	for _, path := range []string{
		"/etc/logrotate.conf", "/etc/logrotate.d/app",
	} {
		t.Run(path, func(t *testing.T) {
			assertFixture(
				t, &LogrotateScanner{}, path,
				"logrotate/malicious-app",
				"HIGH Suspicious logrotate postrotate: "+
					"download-and-execute chain",
			)
		})
	}
}

func TestLogrotateScanner_EveryHook(t *testing.T) {
	for _, hook := range []string{
		"firstaction",
		"prerotate",
		"postrotate",
		"lastaction",
		"preremove",
	} {
		t.Run(hook, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, "/etc/logrotate.d/app",
				"/var/log/app.log {\n    "+hook+"\n        "+
					downloadExec+"\n    endscript\n}\n",
			)

			assertTitles(
				t, scanTree(t, &LogrotateScanner{}, tree),
				"HIGH Suspicious logrotate "+hook+
					": download-and-execute chain",
			)
		})
	}
}

func TestLogrotateScanner_ScriptBoundaries(t *testing.T) {
	const (
		download = "HIGH Suspicious logrotate postrotate: " +
			"download-and-execute chain"
		shell = "MEDIUM Logrotate postrotate runs shell command"
	)

	tests := []struct {
		name   string
		config string
		want   []string
	}{
		{
			name: "comment behind the keyword",
			config: "/var/log/a.log {\n postrotate # reload\n " +
				downloadExec + "\n endscript\n}\n",
			want: []string{download},
		},
		{
			name: "command behind the keyword",
			config: "/var/log/a.log {\n postrotate " +
				downloadExec + "\n endscript\n}\n",
			want: []string{download},
		},
		{
			name: "keyword behind the opening brace",
			config: "/var/log/a.log { postrotate\n " +
				downloadExec + "\n endscript\n}\n",
			want: []string{download},
		},
		{
			name: "keyword behind another option",
			config: "/var/log/a.log {\n missingok postrotate\n " +
				downloadExec + "\n endscript\n}\n",
			want: []string{download},
		},
		{
			name: "backslash in front of the end",
			config: "/tmp/before.log {\n postrotate\n" +
				" /bin/sh /usr/lib/app/reload \\\n endscript\n}\n" +
				"/tmp/after.log {\n}\n",
			want: []string{shell},
		},
		{
			name: "closing brace behind the end",
			config: "/tmp/before.log {\n postrotate\n # " +
				downloadExec + "\n /bin/sh /usr/lib/app/reload\n" +
				" endscript }\n/tmp/after.log {\n}\n",
			want: []string{shell},
		},
		{
			name: "keyword of another block inside a script",
			config: "/var/log/a.log {\n postrotate\n prerotate\n " +
				downloadExec + "\n endscript\n}\n",
			want: []string{download},
		},
		{
			name: "keyword in a file name and in a comment",
			config: "/tmp/postrotate {\n # postrotate\n" +
				" olddir /tmp/old\n}\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, "/etc/logrotate.d/app", tt.config)

			assertTitles(
				t, scanTree(t, &LogrotateScanner{}, tree), tt.want...,
			)
		})
	}
}
