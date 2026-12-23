/*
©AngelaMos | 2026
directory.go

Filesystem directory scanner that streams 50-line chunks

Walks a directory tree, skipping everything on the global path allowlist (.git,
node_modules, vendor, build output, lock files, etc.) and binary file
extensions. Text files are cut into 50-line chunks and sent on an output
channel for concurrent processing. Files larger than MaxSize are skipped
entirely, and counted.

Only regular files are opened. Symbolic links are not followed, so the tree
being scanned cannot pull in files from outside it, and a named pipe or device
cannot block or feed the scan forever.

The path the caller names is held to more than the paths below it: a directory
is scanned whatever it is called, a link is followed, and a path that cannot be
scanned is an error, because an empty result would read as a clean one. Paths
below it that cannot be read are collected for the caller to report.

Key exports:
  Directory - scanner with Path, MaxSize, and Excludes fields
  NewDirectory - constructs a Directory with defaults applied
  Unreadable - errors for the paths the last scan could not read

Connects to:
  source/source.go - implements the Source interface, shares its chunking and
    the choice of files to skip
  rules/registry.go - reads GlobalPathAllowlist
  engine/pipeline.go - receives Chunk values from Directory.Chunks()
  cli/scan.go - creates a Directory and reports its unreadable paths
*/

package source

import (
	"context"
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

type Directory struct {
	Path     string
	MaxSize  int64
	Excludes []string

	unreadable []error
	tooLarge   int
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
	d.unreadable, d.tooLarge = nil, 0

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

func (d *Directory) Unreadable() []error {
	return d.unreadable
}

func (d *Directory) TooLarge() int {
	return d.tooLarge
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
	case info.Size() > d.MaxSize:
		return fmt.Errorf(
			"%s has %d bytes, more than the maximum of %d",
			d.Path, info.Size(), d.MaxSize,
		)
	case isAllowlisted(name):
		return fmt.Errorf(
			"%s is never scanned: %s is on the global path allowlist",
			d.Path, name,
		)
	case isExcluded(name, d.Excludes):
		return nil
	}

	content, err := readFile(d.Path, d.MaxSize)
	if err != nil {
		return err
	}
	return sendChunks(ctx, out, splitIntoChunks(
		content, types.Chunk{FilePath: name},
	))
}

func (d *Directory) visitDir(rel string, err error) error {
	if isAllowlisted(rel) {
		return filepath.SkipDir
	}
	if err != nil && !isExcluded(rel, d.Excludes) {
		d.unreadable = append(d.unreadable, err)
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

	info, err := entry.Info()
	if err != nil {
		d.unreadable = append(d.unreadable, err)
		return nil
	}
	if info.Size() > d.MaxSize {
		d.tooLarge++
		return nil
	}

	content, err := readFile(path, d.MaxSize)
	if err != nil {
		d.unreadable = append(d.unreadable, err)
		return nil
	}
	return sendChunks(ctx, out, splitIntoChunks(
		content, types.Chunk{FilePath: rel},
	))
}

func readFile(path string, limit int64) (string, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck

	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func isAllowlisted(rel string) bool {
	return slices.ContainsFunc(
		rules.GlobalPathAllowlist,
		func(re *regexp.Regexp) bool { return re.MatchString(rel) },
	)
}

var binaryExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".ico": true, ".svg": true,
	".bmp": true, ".tiff": true, ".tif": true,
	".webp": true, ".avif": true, ".heic": true,
	".heif": true, ".psd": true, ".raw": true,
	".cr2":  true,
	".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true,
	".mp3": true, ".mp4": true, ".avi": true,
	".mkv": true, ".mov": true, ".wmv": true,
	".flv": true, ".webm": true, ".flac": true,
	".wav": true, ".ogg": true, ".aac": true,
	".m4a": true,
	".zip": true, ".tar": true, ".gz": true,
	".rar": true, ".7z": true, ".bz2": true,
	".xz": true, ".zst": true, ".lz4": true,
	".lzma": true, ".cab": true,
	".deb": true, ".rpm": true, ".msi": true,
	".dmg": true, ".iso": true, ".img": true,
	".snap": true,
	".pdf":  true, ".exe": true, ".dll": true,
	".so": true, ".dylib": true, ".bin": true,
	".o": true, ".a": true, ".class": true,
	".jar": true, ".war": true, ".ear": true,
	".pyc": true, ".pyo": true, ".wasm": true,
	".db": true, ".sqlite": true, ".sqlite3": true,
	".dat": true, ".npy": true, ".npz": true,
	".h5": true, ".hdf5": true, ".parquet": true,
	".tfrecord": true, ".pkl": true, ".pickle": true,
	".pt": true, ".onnx": true, ".safetensors": true,
}

func isBinaryExt(path string) bool {
	return binaryExts[strings.ToLower(filepath.Ext(path))]
}
