/*
©AngelaMos | 2026
generator_test.go

Tests for the systemd generator scanner

World-writable generators are tested in scanner_test.go.

Tests:
  Every generator is a finding, and so is each suspicious line of a script
  A generator that was just written gets a second finding, rated high
  A masked one is still listed, and the lines of an ELF file are not matched
  All nine directories are read, and one with two names only once
  A system without generators gives no finding

Connects to:
  generator.go - the code under test
  helpers_test.go - plants the files and compares the findings
*/

package scanner

import (
	"os"
	"testing"
)

func TestGeneratorScanner_MaliciousGenerator(t *testing.T) {
	assertFixture(
		t, &GeneratorScanner{},
		"/etc/systemd/system-generators/backdoor-gen",
		"generator/malicious-generator",
		"MEDIUM Systemd generator executable found",
		"HIGH download-and-execute chain",
		"MEDIUM temporary directory reference",
	)
}

func TestGeneratorScanner_RecentlyModified(t *testing.T) {
	tree := t.TempDir()
	writeTestFile(t, plantParent(
		t, tree, "/etc/systemd/system-generators/app",
	), "")

	assertTitles(
		t, scanTree(t, &GeneratorScanner{}, tree),
		"MEDIUM Systemd generator executable found",
		"HIGH Recently modified systemd generator",
	)
}

func TestGeneratorScanner_MaskedGenerator(t *testing.T) {
	tree := t.TempDir()
	plantLink(
		t, tree,
		"/etc/systemd/system-generators/systemd-gpt-auto-generator",
		os.DevNull,
	)

	assertTitles(
		t, scanTree(t, &GeneratorScanner{}, tree),
		"MEDIUM Systemd generator executable found",
	)
}

func TestGeneratorScanner_MatchesScriptsNotMachineCode(
	t *testing.T,
) {
	const found = "MEDIUM Systemd generator executable found"

	tests := []struct {
		name  string
		start string
		want  []string
	}{
		{
			name:  "script",
			start: "#!/bin/sh\n",
			want:  []string{found, "HIGH download-and-execute chain"},
		},
		{
			name:  "ELF file",
			start: "\x7fELF\x02\x01\x01\n",
			want:  []string{found},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(
				t, tree, "/usr/lib/systemd/system-generators/app",
				tt.start+downloadExec+"\n",
			)

			assertTitles(
				t, scanTree(t, &GeneratorScanner{}, tree),
				tt.want...,
			)
		})
	}
}

func TestGeneratorScanner_EveryDirectory(t *testing.T) {
	const found = "MEDIUM Systemd generator executable found"

	for _, dir := range []string{
		"/etc/systemd/system-generators",
		"/run/systemd/system-generators",
		"/usr/local/lib/systemd/system-generators",
		"/usr/lib/systemd/system-generators",
		"/lib/systemd/system-generators",
		"/etc/systemd/user-generators",
		"/run/systemd/user-generators",
		"/usr/local/lib/systemd/user-generators",
		"/usr/lib/systemd/user-generators",
	} {
		t.Run(dir, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, dir+"/app", "")

			assertTitles(
				t, scanTree(t, &GeneratorScanner{}, tree), found,
			)
		})
	}

	t.Run("one directory under two names", func(t *testing.T) {
		tree := t.TempDir()
		plantFile(
			t, tree, "/usr/lib/systemd/system-generators/app", "",
		)
		plantLink(t, tree, "/lib", "usr/lib")

		assertTitles(t, scanTree(t, &GeneratorScanner{}, tree), found)
	})
}

func TestGeneratorScanner_EmptyDir(t *testing.T) {
	g := &GeneratorScanner{}
	findings := g.Scan(openRoot(t, t.TempDir()))

	if len(findings) > 0 {
		t.Errorf(
			"empty generator dirs produced %d findings, want 0",
			len(findings),
		)
	}
}
