// ©AngelaMos | 2026
// bundle_test.go

package rangelab

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocateExtractsRangeOutsideACheckout(t *testing.T) {
	working := t.TempDir()
	cache := t.TempDir()
	t.Chdir(working)
	t.Setenv(EnvComposeDir, "")
	t.Setenv("XDG_CACHE_HOME", cache)
	lab, err := Locate(Ports{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(lab.Dir, cache+string(os.PathSeparator)) {
		t.Fatalf("range did not use the private cache: %s", lab.Dir)
	}
	if err := VerifyOwned(filepath.Join(lab.Dir, composeFile)); err != nil {
		t.Fatal(err)
	}
}

// khaos runs these files with the operator's Docker access, so a directory that
// happens to be above theirs must not be able to provide them.
func TestARangeAboveTheWorkingDirectoryIsNotRun(t *testing.T) {
	planted := t.TempDir()
	if err := errors.Join(
		os.Mkdir(filepath.Join(planted, "range"), 0o700),
		os.WriteFile(
			filepath.Join(planted, "range", composeFile),
			[]byte("name: "+ProjectName+"\nservices: {}\n"), 0o600,
		),
	); err != nil {
		t.Fatal(err)
	}

	below := filepath.Join(planted, "a", "b")
	if err := os.MkdirAll(below, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvComposeDir, "")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	for _, working := range []string{planted, below} {
		t.Chdir(working)
		lab, err := Locate(Ports{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(lab.Dir, planted) {
			t.Fatalf("from %s khaos would run %s", working, lab.Dir)
		}
	}
}

func TestAnExplicitRangeIsUsed(t *testing.T) {
	mine := filepath.Dir(writeCompose(t, "name: "+ProjectName+"\n"))
	t.Setenv(EnvComposeDir, mine)

	lab, err := Locate(Ports{})
	if err != nil || lab.Dir != mine {
		t.Fatalf("dir = %s, err = %v, want %s", lab.Dir, err, mine)
	}
}

func TestExplicitForeignRangeNeverFallsBackToBundle(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv(EnvComposeDir, filepath.Dir(writeCompose(t, "name: foreign\n")))
	if _, err := Locate(Ports{}); err == nil {
		t.Fatal("a foreign explicit range was silently replaced")
	}
}
