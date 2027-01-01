/*
©AngelaMos | 2026
directory.go

Filesystem directory scanner that streams 50-line chunks

Walks a directory tree, skipping everything on the global path allowlist (.git,
node_modules, vendor, build output, lock files, images, etc.). The other files
are cut into 50-line chunks and sent on an output channel for concurrent
processing.

Files larger than MaxSize are skipped entirely. The size that a file reports is
not enough to go by: a log can grow while it is read, and nearly everything in
/proc has the size 0. So readFile looks for one more byte after MaxSize, and
returns either the whole file or an error, never the part that fits.

Only regular files are opened. Symbolic links are not followed, so the tree
being scanned cannot pull in files from outside it, and a named pipe or device
cannot block or feed the scan forever.

The path the caller names is held to more than the paths below it: a directory
is scanned whatever it is called, a link is followed, and a path that cannot be
scanned is an error, because an empty result would read as a clean one. What
cannot be scanned below it goes into NotScanned.

Key exports:
  Directory - scanner with Path, MaxSize, and Excludes fields
  NewDirectory - constructs a Directory with defaults applied

Connects to:
  source/source.go - implements the Source interface, shares its chunking, the
    choice of files to skip, and the list of what was not scanned
  rules/registry.go - reads GlobalPathAllowlist
  engine/pipeline.go - receives Chunk values from Directory.Chunks()
  cli/scan.go - creates a Directory and passes it to the pipeline
*/

package source

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

const defaultMaxFileSize = 1 << 20

var errTooLarge = errors.New("more than the maximum")

type Directory struct {
	Path     string
	MaxSize  int64
	Excludes []string

	gaps
}

func NewDirectory(
	path string, maxSize int64, excludes []string,
) *Directory {
	if maxSize <= 0 {
		maxSize = defaultMaxFileSize
	}
	return &Directory{
		Path:     path,
		MaxSize:  maxSize,
		Excludes: excludes,
	}
}

func (d *Directory) String() string {
	return "directory:" + d.Path
}

func (d *Directory) Chunks(
	ctx context.Context, out chan<- types.Chunk,
) error {
	d.gaps = gaps{}

	info, err := os.Stat(d.Path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return d.scanNamedFile(ctx, info, out)
	}

	root, err := filepath.EvalSymlinks(d.Path)
	if err != nil {
		return err
	}

	return filepath.WalkDir(
		root,
		func(path string, entry fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if path == root {
				return walkErr
			}

			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)

			if entry.IsDir() {
				return d.visitDir(rel+"/", walkErr)
			}
			return d.visitFile(ctx, path, rel, entry, out)
		},
	)
}

func (d *Directory) scanNamedFile(
	ctx context.Context,
	info fs.FileInfo,
	out chan<- types.Chunk,
) error {
	name := filepath.Base(d.Path)
	switch {
	case !info.Mode().IsRegular():
		return fmt.Errorf(
			"%s is neither a regular file nor a directory", d.Path,
		)
	case isAllowlisted(name):
		return fmt.Errorf(
			"%s is never scanned: %s is on the global path allowlist",
			d.Path, name,
		)
	case isExcluded(name, d.Excludes):
		return nil
	}

	data, err := readFile(d.Path, d.MaxSize)
	if err != nil {
		return err
	}
	text := d.decode(d.Path, data)
	if len(text.readings) == 0 {
		return fmt.Errorf(
			"not scanned: %s", strings.Join(d.NotScanned(), "; "),
		)
	}
	return sendChunks(ctx, out, text, types.Chunk{FilePath: name})
}

func (d *Directory) visitDir(rel string, err error) error {
	if isAllowlisted(rel) {
		return filepath.SkipDir
	}
	if err != nil && !isExcluded(rel, d.Excludes) {
		d.notes = append(d.notes, err.Error())
	}
	return nil
}

func (d *Directory) visitFile(
	ctx context.Context,
	path, rel string,
	entry fs.DirEntry,
	out chan<- types.Chunk,
) error {
	if !entry.Type().IsRegular() || isSkipped(rel, d.Excludes) {
		return nil
	}

	data, err := readFile(path, d.MaxSize)
	if errors.Is(err, errTooLarge) {
		d.add(tooLarge, rel)
		return nil
	}
	if err != nil {
		d.notes = append(d.notes, err.Error())
		return nil
	}
	return sendChunks(
		ctx, out, d.decode(rel, data), types.Chunk{FilePath: rel},
	)
}

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck

	overLimit := fmt.Errorf("%s has %w of %d bytes", path, errTooLarge, limit)
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, overLimit
	}

	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err
	}
	if _, err := f.Read(make([]byte, 1)); err != io.EOF {
		return nil, cmp.Or(err, overLimit)
	}
	return data, nil
}

func isAllowlisted(rel string) bool {
	return slices.ContainsFunc(
		rules.GlobalPathAllowlist,
		func(re *regexp.Regexp) bool { return re.MatchString(rel) },
	)
}
