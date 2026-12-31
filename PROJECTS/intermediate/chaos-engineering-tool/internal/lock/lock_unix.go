/*
©AngelaMos | 2026
lock_unix.go

File locks that keep two khaos processes out of each other's way

There is one for the whole instance, one for each fault while khaos applies or
reverts it, one for the journal and one for settling what is in it. The kernel
frees a lock when its process dies. Release() leaves the file in place, and only
Discard() deletes it. A lock on a deleted file keeps nobody out, so Acquire()
starts over if the file that it locked is no longer the one at its path.

Key exports:
  Acquire, AcquireContext - Take a lock now, or try every 20ms until ctx ends
  Discard - Deletes a lock file that nobody needs any more
  ErrHeld, ErrUnsupported - Somebody has it, or the filesystem cannot lock

Connects to:
  workspace.go, shell.go - take the lock of the instance, or see if it is free
  session.go (run), reclaim.go (run) - lock a fault, or the settling of faults
  journal.go - takes one for every read and write
*/

package lock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	dirMode  = 0o700
	fileMode = 0o600

	holderBufBytes = 32

	errOpen        = "open lock file: %w"
	errWrite       = "record lock holder: %w"
	errHeldBy      = "%w (pid %s). wait for it to finish, or stop it and run `khaos reclaim` to revert anything it left behind"
	errUnlockable  = "%w: %v"
	fixUnsupported = ". set KHAOS_STATE_DIR to a local filesystem that supports file locking"
)

var (
	ErrHeld       = errors.New("another khaos instance is already running")
	ErrUnlockable = errors.New(
		"khaos could not take its instance lock, so it cannot be sure another run is not already holding a fault",
	)
	unsupportedFS  = []error{unix.ENOLCK, unix.ENOSYS, unix.EOPNOTSUPP}
	ErrUnsupported = errors.New(
		"this filesystem does not support file locking" + fixUnsupported,
	)

	errDiscarded = errors.New(
		"the lock file left its path before it was locked",
	)
)

type Lock struct {
	file *os.File
}

func AcquireContext(ctx context.Context, path string) (*Lock, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		held, err := Acquire(path)
		if !errors.Is(err, ErrHeld) {
			return held, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func Acquire(path string) (*Lock, error) {
	//nolint:gosec // khaos's own state dir, from statedir.Paths
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, fmt.Errorf(errOpen, err)
	}

	for {
		//nolint:gosec // khaos's own state dir, from statedir.Paths
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, fileMode)
		if err != nil {
			return nil, fmt.Errorf(errOpen, err)
		}

		if err := claim(file, path); err != nil {
			_ = file.Close()
			if errors.Is(err, errDiscarded) {
				continue
			}
			return nil, err
		}

		if err := recordHolder(file); err != nil {
			_ = unix.Flock(fd(file), unix.LOCK_UN)
			_ = file.Close()
			return nil, err
		}

		return &Lock{file: file}, nil
	}
}

func claim(file *os.File, path string) error {
	if err := unix.Flock(
		fd(file),
		unix.LOCK_EX|unix.LOCK_NB,
	); err != nil {
		return classify(err, readHolder(file))
	}

	locked, err := file.Stat()
	if err != nil {
		return fmt.Errorf(errOpen, err)
	}

	//nolint:gosec // khaos's own state dir, from statedir.Paths
	there, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf(errOpen, err)
	}
	if err != nil || !os.SameFile(locked, there) {
		return errDiscarded
	}

	return nil
}

func Discard(path string) error {
	//nolint:gosec // khaos's own state dir, from statedir.Paths
	file, err := os.OpenFile(path, os.O_RDWR, fileMode)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf(errOpen, err)
	}
	defer func() { _ = file.Close() }()

	err = claim(file, path)
	if errors.Is(err, errDiscarded) {
		return nil
	}
	if err != nil {
		return err
	}

	return os.Remove(path)
}

func (l *Lock) Release() error {
	if err := unix.Flock(fd(l.file), unix.LOCK_UN); err != nil {
		_ = l.file.Close()
		return err
	}
	return l.file.Close()
}

func fd(file *os.File) int {
	return int(file.Fd()) //nolint:gosec // bounded by RLIMIT_NOFILE
}

func classify(err error, holder string) error {
	if errors.Is(err, unix.EWOULDBLOCK) {
		return fmt.Errorf(errHeldBy, ErrHeld, orUnknown(holder))
	}

	for _, unsupported := range unsupportedFS {
		if errors.Is(err, unsupported) {
			return fmt.Errorf(errUnlockable, ErrUnsupported, err)
		}
	}

	return fmt.Errorf(errUnlockable, ErrUnlockable, err)
}

func recordHolder(file *os.File) error {
	if err := file.Truncate(0); err != nil {
		return fmt.Errorf(errWrite, err)
	}

	if _, err := file.WriteAt(
		[]byte(strconv.Itoa(os.Getpid())),
		0,
	); err != nil {
		return fmt.Errorf(errWrite, err)
	}

	return file.Sync()
}

func readHolder(file *os.File) string {
	buf := make([]byte, holderBufBytes)

	n, _ := file.ReadAt(buf, 0)
	if n == 0 {
		return ""
	}

	return strings.TrimSpace(string(buf[:n]))
}

func orUnknown(holder string) string {
	if holder == "" {
		return "unknown"
	}
	return holder
}
