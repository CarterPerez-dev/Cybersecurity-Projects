/*
©AngelaMos | 2026
ci_test.go

Tests that the README and the CI workflow agree with the code and the justfile

Older versions of golangci-lint do not know all the settings in .golangci.yml,
so CI has to run the version that the justfile names.

Tests:
  The README says how many experiments can run, without those that Docker hides
  ci.yml pins the linter to the same version as the justfile

Connects to:
  catalog.go (experiment) - lists the experiments, and Masked marks those that
    never run
  README.md, justfile, ci.yml - are read as text
*/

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
