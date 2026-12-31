/*
©AngelaMos | 2026
root.go

Read access to the filesystem tree under scan

Scanners name files the way the target does, such as /etc/crontab, and Root
finds them below the --root directory. Whatever is reported keeps those names,
so an image gives the same findings wherever it is mounted. Root follows links
itself, because an absolute link in a mounted image has to restart at the top
of the image, where the kernel would lead onto the scanning host.

Whoever controls the target controls these files, so only regular ones are
opened. The open neither follows a link at the end of the path nor waits on a
pipe, and the result is checked again, because the owner can swap a file after
the first look at it. A directory swapped for a link goes unnoticed and can
lead out of the tree. A read stops at maxFileSize or at the size the file
reports. The second limit matters for files such as /proc/kmsg, which report no
size and then block the reader. Those count as empty. A checksum takes no
memory for the content, so it goes up to maxHashedSize, which leaves room for
generators that are compiled programs. Whatever else exists but was not read in
full is recorded, because a scan that skipped it silently would look clean.

Glob is meant to find at least what glob(3) finds. Known gaps, which nothing
records, are . and .., a backslash in front of a slash, an escaped one in front
of a bracket, and a ? for one byte of an accented letter. It takes a character
class for any text and does not leave out hidden files. Wildcards can multiply,
so each level of a pattern ends after maxGlobMatches paths.

Home directories come from /home, /root and /etc/passwd. Domain accounts are in
none of those lists when their homes sit one level deeper, as in
/home/CORP/alice, so a directory in /home that does not look like a home is
searched too. Those come last, since a user can plant links there and Distinct
keeps the first of several paths that lead to one place. The scanners need the
same for system paths, because most distributions link /lib to /usr/lib.
*/

package scanner

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	maxFileSize     = 4 << 20
	maxHashedSize   = 64 << 20
	checksumSize    = 16
	maxLinks        = 40
	maxGlobMatches  = 1000
	otherWrite      = 0o002
	elfMagic        = "\x7fELF"
	wildcards       = `*?[\`
	passwdHomeField = 5
	unknownHostname = "unknown"
)

var (
	errNotRegular  = errors.New("not a regular file")
	errGlobMatches = fmt.Errorf(
		"only the first %d matches were followed", maxGlobMatches,
	)
	errNoEtc = errors.New(
		"not found, is this the root of a Linux filesystem?",
	)
)

var (
	characterClass  = regexp.MustCompile(`\\?\[.*\]`)
	literalBrackets = strings.NewReplacer(`\[`, `\[`, `[`, `\[`)
)

var homeMarkers = slices.Concat(
	[]string{".ssh", ".config"}, userProfileFiles,
)

type Root struct {
	dir     string
	mu      sync.Mutex
	skipped map[string]string
}

func OpenRoot(dir string) (*Root, error) {
	if _, err := os.ReadDir(dir); err != nil {
		return nil, fmt.Errorf("opening scan root: %w", err)
	}
	return &Root{dir: dir, skipped: map[string]string{}}, nil
}

func (r *Root) hostPath(path string) string {
	return filepath.Join(r.dir, path)
}

func (r *Root) Hostname() string {
	if filepath.Clean(r.dir) == "/" {
		if name, err := os.Hostname(); err == nil {
			return name
		}
	}

	for _, line := range r.ReadLines("/etc/hostname") {
		if !IsCommentOrEmpty(line) {
			return strings.TrimSpace(line)
		}
	}
	return unknownHostname
}

func (r *Root) Skipped() []types.SkippedPath {
	r.mu.Lock()
	defer r.mu.Unlock()

	list := make([]types.SkippedPath, 0, len(r.skipped))
	for _, path := range slices.Sorted(maps.Keys(r.skipped)) {
		list = append(list, types.SkippedPath{
			Path: path, Reason: r.skipped[path],
		})
	}
	return list
}

func (r *Root) skip(path string, err error) {
	if err == nil || errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, syscall.ENOTDIR) {
		return
	}

	reason := err.Error()
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		reason = pathErr.Err.Error()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipped[path] = reason
}

func (r *Root) resolve(path string) (string, error) {
	resolved := "/"
	links := 0
	pending := strings.Split(path, "/")

	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]

		next := filepath.Join(resolved, name)
		if name == "" || name == "." || name == ".." {
			resolved = next
			continue
		}

		target, err := os.Readlink(r.hostPath(next))
		if errors.Is(err, syscall.EINVAL) {
			resolved = next
			continue
		}
		if err != nil {
			return resolved, err
		}

		links++
		if links > maxLinks {
			return path, syscall.ELOOP
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return resolved, nil
}

func (r *Root) stat(path string) (string, fs.FileInfo, error) {
	resolved, err := r.resolve(path)
	if err != nil {
		r.skip(resolved, err)
		return "", nil, err
	}

	info, err := os.Stat(r.hostPath(resolved))
	r.skip(path, err)
	return resolved, info, err
}

func (r *Root) open(path string) (*os.File, int64, error) {
	resolved, info, err := r.stat(path)
	if err != nil {
		return nil, 0, err
	}
	if info.IsDir() || resolved == os.DevNull {
		return nil, 0, fs.ErrNotExist
	}
	if !info.Mode().IsRegular() {
		r.skip(path, errNotRegular)
		return nil, 0, errNotRegular
	}

	f, size, err := openRegular(r.hostPath(resolved))
	r.skip(path, err)
	return f, size, err
}

func openRegular(path string) (*os.File, int64, error) {
	f, err := os.OpenFile( //nolint:gosec
		path,
		os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0,
	)
	if err != nil {
		return nil, 0, err
	}

	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	return f, info.Size(), nil
}

func (r *Root) ReadLines(path string) []string {
	var data strings.Builder
	if !r.read(path, maxFileSize, &data) {
		return nil
	}
	return strings.Split(data.String(), "\n")
}

func (r *Root) Checksum(path string) string {
	sum := sha256.New()
	if !r.read(path, maxHashedSize, sum) {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil)[:checksumSize])
}

func (r *Root) read(path string, limit int64, to io.Writer) bool {
	f, size, err := r.open(path)
	if err != nil {
		return false
	}
	defer f.Close() //nolint:errcheck

	_, err = io.Copy(to, io.LimitReader(f, min(size, limit)))
	if err == nil && size > limit {
		err = errTooLarge(limit)
	}
	r.skip(path, err)
	return true
}

func errTooLarge(limit int64) error {
	return fmt.Errorf("only the first %d MiB were read", limit>>20)
}

func (r *Root) IsELF(path string) bool {
	f, _, err := r.open(path)
	if err != nil {
		return false
	}
	defer f.Close() //nolint:errcheck

	magic := make([]byte, len(elfMagic))
	_, err = io.ReadFull(f, magic)
	return err == nil && string(magic) == elfMagic
}

func (r *Root) ListDir(dir string) []os.DirEntry {
	resolved, _, err := r.stat(dir)
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(r.hostPath(resolved))
	r.skip(dir, err)
	return entries
}

func (r *Root) ListFiles(dir string) []string {
	var paths []string
	for _, e := range r.ListDir(dir) {
		if !e.IsDir() {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return paths
}

func (r *Root) Glob(pattern string) []string {
	paths := []string{""}
	for _, name := range strings.Split(pattern, "/") {
		if name == "" {
			continue
		}
		if !strings.ContainsAny(name, wildcards) {
			for i := range paths {
				paths[i] += "/" + name
			}
			continue
		}

		name = literalBrackets.Replace(
			characterClass.ReplaceAllString(name, "*"),
		)
		var matches []string
		for _, dir := range paths {
			matches = append(matches, r.matchNames(dir, name)...)
			if len(matches) > maxGlobMatches {
				r.skip(pattern, errGlobMatches)
				matches = matches[:maxGlobMatches]
				break
			}
		}
		paths = matches
	}
	return slices.DeleteFunc(paths, func(path string) bool {
		return !r.FileExists(path)
	})
}

func (r *Root) matchNames(dir, pattern string) []string {
	var matches []string
	for _, e := range r.ListDir(cmp.Or(dir, "/")) {
		matched, err := filepath.Match(pattern, e.Name())
		if err == nil && matched {
			matches = append(matches, dir+"/"+e.Name())
		}
	}
	return matches
}

func (r *Root) FileExists(path string) bool {
	_, _, err := r.stat(path)
	return err == nil
}

func (r *Root) regularFile(path string) (fs.FileInfo, bool) {
	_, info, err := r.stat(path)
	return info, err == nil && info.Mode().IsRegular()
}

func (r *Root) IsWorldWritable(path string) bool {
	info, ok := r.regularFile(path)
	return ok && info.Mode().Perm()&otherWrite != 0
}

func (r *Root) ModifiedWithin(path string, d time.Duration) bool {
	info, ok := r.regularFile(path)
	return ok && time.Since(info.ModTime()) < d
}

func (r *Root) FindUserDirs() []string {
	var listed, nested []string
	for _, e := range r.ListDir("/home") {
		dir := filepath.Join("/home", e.Name())
		listed = append(listed, dir)
		if r.looksLikeHome(dir) {
			continue
		}
		for _, sub := range r.ListDir(dir) {
			nested = append(nested, filepath.Join(dir, sub.Name()))
		}
	}

	return r.Distinct(slices.Concat(
		listed, []string{"/root"}, r.passwdHomes(), nested,
	))
}

func (r *Root) Distinct(paths []string) []string {
	var distinct []string
	seen := map[string]bool{}
	for _, path := range paths {
		resolved, _, err := r.stat(path)
		if err != nil || seen[resolved] {
			continue
		}
		seen[resolved] = true
		distinct = append(distinct, path)
	}
	return distinct
}

func (r *Root) looksLikeHome(dir string) bool {
	return slices.ContainsFunc(homeMarkers, func(name string) bool {
		return r.FileExists(filepath.Join(dir, name))
	})
}

func (r *Root) passwdHomes() []string {
	var homes []string
	for _, line := range r.ReadLines("/etc/passwd") {
		fields := strings.Split(line, ":")
		if len(fields) > passwdHomeField &&
			filepath.IsAbs(fields[passwdHomeField]) {
			homes = append(
				homes, filepath.Clean(fields[passwdHomeField]),
			)
		}
	}
	return homes
}
