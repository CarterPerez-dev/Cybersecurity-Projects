/*
©AngelaMos | 2026
completion_test.go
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
