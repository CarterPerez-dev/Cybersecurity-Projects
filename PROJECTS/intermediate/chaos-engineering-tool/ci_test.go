// ©AngelaMos | 2026
// ci_test.go

package khaos

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
)

func TestTheREADMECountsTheExperimentsThatCanRun(t *testing.T) {
	runs, masked := 0, 0
	for _, definition := range experiment.Catalog() {
		if definition.Masked == nil {
			runs++
		} else {
			masked++
		}
	}
	if masked == 0 {
		t.Fatal("no experiment is masked, so this counts nothing")
	}

	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(
		"- %d experiments across", runs,
	); !strings.Contains(string(readme), want) {
		t.Errorf("README.md does not say %q", want)
	}
}

// .golangci.yml is written for one version of the linter, and an older one
// refuses to read it, which ends CI before the first test.
func TestCIPinsTheLinterVersionTheJustfileNames(t *testing.T) {
	version := func(path, pattern string) string {
		t.Helper()

		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(pattern).FindSubmatch(contents)
		if found == nil {
			t.Fatalf("%s names no linter version", path)
		}

		return string(found[1])
	}

	named := version("justfile", `(?m)^linter-version := "(\S+)"$`)
	pinned := version(
		".github/workflows/ci.yml",
		`golangci-lint-action@\S+\s+with:\s+version: (\S+)`,
	)
	if pinned != named {
		t.Fatalf(
			"CI lints with %s and `just lint-version` says %s",
			pinned,
			named,
		)
	}
}
