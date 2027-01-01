/*
©AngelaMos | 2026
mode_test.go

Tests for the permissions of a secret, and for where its original is kept

To look at the file in the middle of a restore, one test puts a named pipe in
the place of the original. The restore then waits until the test writes to it.

Tests:
  An emptied or shortened secret keeps its mode, so the service still reads it
  A restore never shuts out a reader that the original had
  The original is not kept on another filesystem, and the secret stays as it is

Connects to:
  secretfile.go - has writing() and besideTheSecret(), the code under test
  secretfile_test.go - has seeded(), modeOf() and the text of the secret
*/

package secretfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const everyReadBit = 0o444

func permOf(t *testing.T, path string) os.FileMode {
	t.Helper()

	return modeOf(t, path).Mode().Perm()
}

func TestAnInPlaceFaultKeepsTheModeTheServiceReadsThrough(t *testing.T) {
	for _, kind := range []Kind{Empty, Truncated} {
		for _, mode := range []os.FileMode{0o444, 0o440, 0o400} {
			t.Run(fmt.Sprintf("%s/%04o", kind, mode), func(t *testing.T) {
				path, aside := seeded(t)
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}

				mutation := Mutation{Kind: kind, Path: path, Aside: aside}
				if err := mutation.Apply(); err != nil {
					t.Fatal(err)
				}
				if got := permOf(t, path); got != mode {
					t.Fatalf(
						"mode %04o became %04o for the whole fault, so a service that is not the owner is refused the file and never meets its contents",
						mode,
						got,
					)
				}

				if err := mutation.Restore(); err != nil {
					t.Fatal(err)
				}
				if got := permOf(t, path); got != mode {
					t.Fatalf("restored as %04o, want %04o", got, mode)
				}
			})
		}
	}
}

func TestARestoreNeverLocksOutAReaderTheOriginalHad(t *testing.T) {
	path, aside := seeded(t)
	if err := os.Chmod(path, everyReadBit); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(aside, secretPerm|ownerWrite); err != nil {
		t.Skipf("no named pipes here: %v", err)
	}

	restored := make(chan error, 1)
	go func() {
		restored <- (Mutation{Kind: Empty, Path: path, Aside: aside}).Restore()
	}()

	during := permOf(t, path)
	for limit := time.Now().Add(5 * time.Second); during&ownerWrite == 0; {
		if time.Now().After(limit) {
			t.Fatal("the restore never opened the secret for writing")
		}
		time.Sleep(time.Millisecond)
		during = permOf(t, path)
	}

	if err := os.WriteFile(aside, []byte(original), 0); err != nil {
		t.Fatal(err)
	}
	if err := <-restored; err != nil {
		t.Fatal(err)
	}

	if during&everyReadBit != everyReadBit {
		t.Fatalf(
			"khaos restores through mode %04o, which locks out every reader but the owner",
			during,
		)
	}
}

func TestAnOriginalIsOnlyKeptOnTheFilesystemOfTheSecret(t *testing.T) {
	elsewhere, err := os.MkdirTemp("/dev/shm", "khaos-secretfile-")
	if err != nil {
		t.Skipf("no second filesystem to keep an original on: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(elsewhere) })

	for _, name := range Kinds() {
		t.Run(name, func(t *testing.T) {
			path, _ := seeded(t)
			aside := filepath.Join(elsewhere, name)
			if deviceOf(t, path) == deviceOf(t, elsewhere) {
				t.Skip("both directories are on one filesystem here")
			}

			err := (Mutation{Kind: Kind(name), Path: path, Aside: aside}).Apply()
			if !errors.Is(err, ErrBadPath) {
				t.Fatalf(
					"the original went to a filesystem that need not outlive the helper: %v",
					err,
				)
			}

			body, err := os.ReadFile(path)
			if err != nil || string(body) != original {
				t.Fatalf("the refused secret now reads %q (%v)", body, err)
			}
			if _, err := os.Stat(aside); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("a refused fault left a copy at %s", aside)
			}
		})
	}
}

func deviceOf(t *testing.T, path string) uint64 {
	t.Helper()

	stat, ok := modeOf(t, path).Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("this platform does not report a device")
	}

	return stat.Dev
}
