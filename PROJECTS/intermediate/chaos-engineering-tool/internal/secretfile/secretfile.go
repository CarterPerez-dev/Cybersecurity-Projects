/*
©AngelaMos | 2026
secretfile.go

Breaks one secret file and puts the original back

Apply and Restore run in khaos's helper containers. The original stays beside
the secret, because the helper that restores it is another container than the
one that broke it. Except for Missing, both work on the file itself, because a
service that keeps it open would never see a new one. The backup gets its name
only when it is complete and on disk, because Restore takes whatever has that
name for the whole secret. Before that os.CreateTemp names it, not a caller.

Key exports:
  Mutation - The paths and the kind, with Apply(), Restore() and Validate()
  Kind, Kinds - Empty, Truncated, Missing and Unreadable
  AsideFor, Describe - Where the original is kept, and a fault in words

Connects to:
  secretcmd.go - calls Apply() or Restore() inside the helper
  secretfault.go - registers every kind and starts the helper
  secret.go - builds the Mutation out of the parameters
*/

package secretfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

type Kind string

const (
	Empty Kind = "empty"

	Truncated Kind = "truncated"

	Missing Kind = "missing"

	Unreadable Kind = "unreadable"
)

const (
	AsideSuffix = ".khaos-held"

	unreadableMode = 0o000

	ownerWrite = 0o200

	defaultTruncate = 4

	tempPrefix = ".khaos-holding-"

	describeEmpty = "truncate %s to zero bytes in place, which is the one secret fault that is not an error at the syscall level: os.ReadFile returns no error and an empty slice, so every error-handling path in the target is bypassed"

	describeTruncated = "cut %s down to a few bytes in place, which leaves a silently WRONG key rather than a missing one"

	describeMissing = "move %s aside so it is gone from the target's own filesystem"

	describeUnreadable = "make %s unreadable in place, which is the one shape of the four that errors on the read itself and is the natural negative control for the empty one"

	errUnknownKind = "%w: %q (known secret faults: %s)"
	errNoPath      = "%w: a secret fault needs the path of the file it acts on"
	errRelative    = "%w: %q is not an absolute path inside the container"
	errSelfAside   = "%w: the path khaos would keep the original at is the secret itself"
	errNoSecret    = "%s does not exist in the container, so there is no secret for khaos to break"
	errHeldExists  = "%s already exists, so khaos will not overwrite what may be another run's original"
	errNoHeld      = "%s does not exist, so khaos has nothing to restore the secret from"
	errElsewhere   = "%w: %s is not on the filesystem that holds %s, so the original could be gone by the time khaos has to put it back"
)

var ErrUnknownKind = errors.New(
	"no secret fault is registered under that name",
)

var ErrBadPath = errors.New(
	"that is not a path khaos will act on",
)

type Mutation struct {
	Kind         Kind    `json:"kind"`
	Path         string  `json:"path"`
	Aside        string  `json:"aside"`
	Bytes        int     `json:"bytes,omitempty"`
	OriginalMode *uint32 `json:"original_mode,omitempty"`
	OriginalSize *int64  `json:"original_size,omitempty"`
}

func Kinds() []string {
	return []string{
		string(Empty),
		string(Missing),
		string(Truncated),
		string(Unreadable),
	}
}

func Describe(kind Kind, path string) string {
	switch kind {
	case Empty:
		return fmt.Sprintf(describeEmpty, path)
	case Truncated:
		return fmt.Sprintf(describeTruncated, path)
	case Missing:
		return fmt.Sprintf(describeMissing, path)
	case Unreadable:
		return fmt.Sprintf(describeUnreadable, path)
	default:
		return string(kind)
	}
}

func AsideFor(path string) string {
	return path + AsideSuffix
}

func (m Mutation) Validate() error {
	if !slices.Contains(Kinds(), string(m.Kind)) {
		return fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			m.Kind,
			strings.Join(Kinds(), ", "),
		)
	}

	if m.Path == "" {
		return fmt.Errorf(errNoPath, ErrBadPath)
	}

	if !filepath.IsAbs(m.Path) {
		return fmt.Errorf(errRelative, ErrBadPath, m.Path)
	}

	if m.Aside == "" || m.Aside == m.Path {
		return fmt.Errorf(errSelfAside, ErrBadPath)
	}

	if !filepath.IsAbs(m.Aside) {
		return fmt.Errorf(errRelative, ErrBadPath, m.Aside)
	}

	return nil
}

func (m Mutation) Apply() error {
	if err := m.Validate(); err != nil {
		return err
	}

	info, err := os.Stat(m.Path)
	if err != nil {
		return fmt.Errorf(errNoSecret, m.Path)
	}

	if _, err := os.Stat(m.Aside); err == nil {
		return fmt.Errorf(errHeldExists, m.Aside)
	}

	if err := m.besideTheSecret(info); err != nil {
		return err
	}

	switch m.Kind {
	case Missing:
		return os.Rename(m.Path, m.Aside)

	case Empty:
		return m.cut(info, 0)

	case Truncated:
		return m.cut(info, m.keep(info.Size()))

	case Unreadable:
		if err := m.hold(info); err != nil {
			return err
		}

		return os.Chmod(m.Path, unreadableMode)

	default:
		return fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			m.Kind,
			strings.Join(Kinds(), ", "),
		)
	}
}

func (m Mutation) besideTheSecret(info os.FileInfo) error {
	directory, err := os.Stat(filepath.Dir(m.Aside))
	if err != nil {
		return err
	}

	secret, ok := info.Sys().(*syscall.Stat_t)
	beside, also := directory.Sys().(*syscall.Stat_t)

	if ok && also && secret.Dev != beside.Dev {
		return fmt.Errorf(errElsewhere, ErrBadPath, m.Aside, m.Path)
	}

	return nil
}

func (m Mutation) hold(info os.FileInfo) error {
	return publishCopy(m.Path, m.Aside, info.Mode())
}

func (m Mutation) cut(info os.FileInfo, size int64) error {
	if err := m.hold(info); err != nil {
		return err
	}

	return writing(m.Path, info.Mode().Perm(), func() error {
		return os.Truncate(m.Path, size)
	})
}

func writing(path string, mode os.FileMode, write func() error) error {
	if err := os.Chmod(path, mode|ownerWrite); err != nil {
		return err
	}

	return errors.Join(write(), os.Chmod(path, mode))
}

func (m Mutation) keep(size int64) int64 {
	want := int64(m.Bytes)
	if want <= 0 {
		want = defaultTruncate
	}

	if want >= size {
		want = size / 2
	}

	return want
}

func (m Mutation) Restore() error {
	if err := m.Validate(); err != nil {
		return err
	}

	held, err := os.Stat(m.Aside)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if m.alreadyRestored() {
			return nil
		}

		return fmt.Errorf(errNoHeld, m.Aside)
	}

	if m.Kind == Missing {
		return os.Rename(m.Aside, m.Path)
	}

	broken, err := os.Stat(m.Path)
	if err != nil {
		return err
	}

	if err := writing(m.Path, broken.Mode().Perm(), func() error {
		return copyInto(m.Aside, m.Path, held.Mode())
	}); err != nil {
		return err
	}

	if err := os.Chmod(m.Path, held.Mode().Perm()); err != nil {
		return err
	}

	return os.Remove(m.Aside)
}

func (m Mutation) alreadyRestored() bool {
	info, err := os.Stat(m.Path)
	if err != nil {
		return false
	}
	if m.OriginalSize != nil && info.Size() != *m.OriginalSize {
		return false
	}
	if m.OriginalMode != nil {
		return uint32(info.Mode().Perm()) == *m.OriginalMode
	}
	return m.Kind != Unreadable || info.Mode().Perm() != unreadableMode
}

func publishCopy(from, to string, mode os.FileMode) error {
	//nolint:gosec // the path is the fault's subject, guarded by the nonce
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()

	temp, err := os.CreateTemp(filepath.Dir(to), tempPrefix)
	if err != nil {
		return err
	}

	published := false

	defer func() {
		if !published {
			_ = temp.Close()
			//nolint:gosec // os.CreateTemp's own name, in the directory
			_ = os.Remove(temp.Name())
		}
	}()

	if _, err := io.Copy(temp, source); err != nil {
		return err
	}

	if err := temp.Sync(); err != nil {
		return err
	}

	if err := temp.Chmod(mode.Perm()); err != nil {
		return err
	}

	if err := temp.Close(); err != nil {
		return err
	}

	//nolint:gosec // same: both paths are khaos's own, and the rename is what
	// makes the backup's existence mean it is complete
	if err := os.Rename(temp.Name(), to); err != nil {
		return err
	}

	published = true

	return nil
}

func copyInto(from, to string, mode os.FileMode) error {
	//nolint:gosec // the path is the fault's subject, guarded by the nonce
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()

	//nolint:gosec // same: this command exists to write the path it is given
	target, err := os.OpenFile(
		to,
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC,
		mode.Perm(),
	)
	if err != nil {
		return err
	}

	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		return err
	}

	return target.Close()
}
