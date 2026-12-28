// ©AngelaMos | 2026
// justfile_test.go

package khaos

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func installedJust(t *testing.T) string {
	t.Helper()

	just, err := exec.LookPath("just")
	if err != nil {
		t.Skip("just is not installed")
	}

	return just
}

func TestJustHandsArgumentsOnTheWayTheyWereGiven(t *testing.T) {
	just, bin := installedJust(t), t.TempDir()
	if err := os.WriteFile(
		filepath.Join(bin, "go"),
		[]byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700,
	); err != nil {
		t.Fatal(err)
	}

	given := []string{
		"run", "./cmd/khaos", "plan", "--token", "two words", "; echo mine",
		`$HOME "quoted"`,
	}
	run := exec.CommandContext(t.Context(), just, append(
		[]string{"run"}, given[2:]...,
	)...)
	run.Env = append(
		os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	said, err := run.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(
		strings.TrimSuffix(string(said), "\n"), "\n",
	); !slices.Equal(got, given) {
		t.Fatalf("go was started with %q, want %q", got, given)
	}
}

// Every suite brings Docker containers up and down, and the last of them is the
// first to need a parser for what khaos writes.
func TestTheGateNamesEveryMissingToolBeforeItStarts(t *testing.T) {
	just := installedJust(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}

	for name, each := range map[string]struct {
		cgo   string
		needs []string
	}{
		"where go finds no C compiler": {
			cgo: "0",
			needs: []string{
				"shellcheck", "promtool", "python3",
				"cgo, which takes a C compiler such as gcc",
			},
		},
		"where it finds one": {
			cgo: "1", needs: []string{"shellcheck", "promtool", "python3"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			started := filepath.Join(bin, "started")
			if err := os.Symlink(
				bash, filepath.Join(bin, "bash"),
			); err != nil {
				t.Fatal(err)
			}
			for _, tool := range []string{
				"golangci-lint", "curl", "docker", "go",
			} {
				if err := os.WriteFile(filepath.Join(bin, tool), []byte(
					`#!/bin/sh
case "$*" in
"compose version") ;;
"env CGO_ENABLED") echo `+each.cgo+` ;;
*) echo `+tool+` >>"`+started+`" ;;
esac
`,
				), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			gate := exec.CommandContext(t.Context(), just, "gate")
			gate.Env = []string{"PATH=" + bin, "HOME=" + t.TempDir()}
			said, err := gate.CombinedOutput()
			if err == nil {
				t.Fatalf("the gate passed without its tools:\n%s", said)
			}
			var named []string
			for line := range strings.Lines(string(said)) {
				if tool, missing := strings.CutPrefix(
					strings.TrimSpace(line), "just gate needs ",
				); missing {
					named = append(named, tool)
				}
			}
			if !slices.Equal(named, each.needs) {
				t.Errorf("named %q, want %q:\n%s", named, each.needs, said)
			}
			if ran, err := os.ReadFile(started); err == nil {
				t.Errorf("the gate had started already: %s", ran)
			}
		})
	}
}
