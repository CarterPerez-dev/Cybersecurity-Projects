/*
©AngelaMos | 2026
resolver_test.go

Tests for telling a static khaos binary from a dynamic one

The first test builds khaos with cgo and without, because the test binary itself
could be either. It is skipped if one of the builds fails.

Tests:
  A static build is accepted, and a dynamic one is refused with the way out
  A missing file and a shell script do not pass for a static binary

Connects to:
  resolver.go - has staticELF(), the code under test
*/

package dockerx

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticELFRejectsADynamicBinary(t *testing.T) {
	dir := t.TempDir()

	build := func(cgo string) string {
		t.Helper()

		out := filepath.Join(dir, "khaos-"+cgo)

		cmd := exec.Command("go", "build", "-o", out, "../../cmd/khaos")
		cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)

		if output, err := cmd.CombinedOutput(); err != nil {
			t.Skipf(
				"cannot build with CGO_ENABLED=%s: %v: %s",
				cgo,
				err,
				output,
			)
		}

		return out
	}

	static := build("0")

	if err := staticELF(static); err != nil {
		t.Errorf("a CGO_ENABLED=0 build was rejected: %v", err)
	}

	dynamic := build("1")

	err := staticELF(dynamic)
	if err == nil {
		t.Fatal(
			"a dynamically linked binary was accepted as its own container " +
				"image, so the guard cannot detect the build it exists to refuse",
		)
	}

	if !errors.Is(err, ErrDynamicSelf) {
		t.Errorf("error %v, want %v", err, ErrDynamicSelf)
	}

	for _, want := range []string{
		"CGO_ENABLED=0",
		"resolver up",
		"already exists",
		"secret_file_",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal never mentions %q: %v", want, err)
		}
	}
}

func TestStaticELFRefusesWhatItCannotRead(t *testing.T) {
	if err := staticELF(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a file that does not exist passed as a static binary")
	}

	notELF := filepath.Join(t.TempDir(), "notelf")
	if err := os.WriteFile(
		notELF,
		[]byte("#!/bin/sh\necho hi\n"),
		0o600,
	); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := staticELF(notELF); err == nil {
		t.Fatal("a shell script passed as a static binary")
	}
}
