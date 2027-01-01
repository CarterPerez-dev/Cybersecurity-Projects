/*
©AngelaMos | 2026
justfile_test.go

Tests for how the recipes of the justfile pass on their arguments

The real just runs the recipes, but go and rsync are stubs that only write down
what they were called with, so nothing is built or copied. Some arguments
contain shell commands that would create a file, and that file must not appear.
Without just the tests are skipped.

Tests:
  run and watch pass on every argument unchanged
  publish takes its target as one directory, and quotes it in what it prints

Connects to:
  justfile - has the recipes
*/

package nadezhda

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type recipes struct {
	t       *testing.T
	just    string
	dir     string
	tripped string
}

func newRecipes(t *testing.T) recipes {
	t.Helper()
	just, err := exec.LookPath("just")
	if err != nil {
		t.Skip("the recipes need just")
	}
	dir := t.TempDir()
	r := recipes{t: t, just: just, dir: dir, tripped: filepath.Join(dir, "tripped")}
	for _, tool := range []string{"go", "rsync"} {
		stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + filepath.Join(dir, "received") + "\"\n"
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(stub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r recipes) run(args ...string) (output string, received []string) {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), r.just, args...)
	cmd.Env = append(os.Environ(), "HOME="+r.dir, "PATH="+r.dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("just %q: %v\n%s", args, err, out)
	}
	if _, err := os.Stat(r.tripped); !errors.Is(err, os.ErrNotExist) {
		r.t.Errorf("just %q ran a part of its arguments as a command: %v", args, err)
	}
	lines, err := os.ReadFile(filepath.Join(r.dir, "received"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(out), strings.Split(strings.TrimSuffix(string(lines), "\n"), "\n")
}

func TestRecipesPassArgumentsUnchanged(t *testing.T) {
	r := newRecipes(t)
	given := []string{"--db", "my news.db", "x; touch " + r.tripped, "$(touch " + r.tripped + ")", "*"}
	for recipe, command := range map[string][]string{
		"run":   {"run", "./cmd/nadezhda"},
		"watch": {"run", "./cmd/nadezhda", "watch"},
	} {
		if _, got := r.run(recipe); !slices.Equal(got, command) {
			t.Errorf("just %s runs go with %q, want %q", recipe, got, command)
		}
		want := slices.Concat(command, given)
		if _, got := r.run(slices.Concat([]string{recipe}, given)...); !slices.Equal(got, want) {
			t.Errorf("just %s runs go with %q, want %q", recipe, got, want)
		}
	}
}

func TestPublishTakesItsTargetAsOneDirectory(t *testing.T) {
	r := newRecipes(t)
	odd := filepath.Join(r.dir, "my repo; touch "+r.tripped+"; $(touch "+r.tripped+")")
	for want, args := range map[string][]string{
		filepath.Join(r.dir, "dev", "nadezhda"): {"publish"},
		odd:                                     {"publish", odd},
	} {
		out, received := r.run(args...)
		if got := received[len(received)-1]; got != want {
			t.Errorf("just %q copies to %q, want %q", args, got, want)
		}
		for _, message := range []string{"synced this project -> " + want + " ", "cd '" + want + "' && git add -A"} {
			if !strings.Contains(out, message) {
				t.Errorf("just %q does not print %q:\n%s", args, message, out)
			}
		}
	}
}
