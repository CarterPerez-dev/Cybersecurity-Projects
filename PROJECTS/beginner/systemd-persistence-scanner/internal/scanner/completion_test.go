/*
©AngelaMos | 2026
completion_test.go

Tests for the bash completion scanner

Tests:
  An ordinary completion script gives no finding
  A download piped into bash is found in /etc and in a home directory

Connects to:
  completion.go - the code under test
  helpers_test.go - assertFixture() plants the scripts from testdata
*/

package scanner

import "testing"

func TestCompletionScanner_CleanScript(t *testing.T) {
	assertFixture(
		t, &CompletionScanner{}, "/etc/bash_completion.d/mytool",
		"completion/clean-completion",
	)
}

func TestCompletionScanner_MaliciousScript(t *testing.T) {
	for _, path := range []string{
		"/etc/bash_completion.d/git",
		"/home/a/.bash_completion",
	} {
		t.Run(path, func(t *testing.T) {
			assertFixture(
				t, &CompletionScanner{}, path,
				"completion/malicious-completion",
				"HIGH download-and-execute chain",
			)
		})
	}
}
