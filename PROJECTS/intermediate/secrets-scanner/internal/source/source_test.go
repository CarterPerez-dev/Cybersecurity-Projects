/*
©AngelaMos | 2026
source_test.go

Tests for source/source.go and source/directory.go

What scanEverywhere tests holds for a directory, the staged files, and the
history alike.

Tests:
  Directory source emits chunks for text files, skips images
  Directory exclude patterns suppress matching files
  Directory skips .git directory automatically
  Max file size limit skips oversized files and names them
  A file that is exactly as long as the limit is read, also with the largest
    limit there is
  Files longer than 50 lines split into multiple chunks with correct LineStart
  Line numbers stay right after blank lines, CRLF endings, and very long lines
  A named file keeps its name and still honors the exclude patterns
  A named archive is searched and named like one below a directory
  A path that cannot be scanned is an error, never an empty result
  The skip list and the lock file list apply below the named path, not to it
  Links inside the tree are not followed, a link named as the path is
  Context cancellation propagates from Chunks() as context.Canceled
  Directory String() returns "directory:<path>"
  A blank exclude entry excludes nothing, in a directory and in a repository
  splitIntoChunks produces 50-line windows with correct LineStart offsets, and
    with the last lines above each of them
  splitIntoChunks turns CRLF line endings into LF
  A blank file sends one chunk, so that it counts as read
  UTF-16 is read like any other text, in both byte orders
  So is every part of a file that has UTF-16 and plain text in it, or both byte
    orders, with the line numbers of the whole file. Without a byte order mark
    at its start, the file is named as binary as well
  Two texts in one line of a binary file do not run into each other
  Chunks are inexact if the file is not text in a single encoding
  Four letters in a row, each with a zero byte behind it, are UTF-16
  A text file is read whatever its name says
  A file with a zero byte in it is searched and named as binary, and so is one
    without a zero byte that is not text in any encoding
  Something that is not UTF-8 is only text if it has a space or a line feed and
    no control character that text does not use
  Text that has nothing in common with ASCII, as in EBCDIC, is named as well
  Text in another encoding than UTF-8 is searched and not named, and neither
    are the control characters that text files use
  Compressed files are searched for what is stored in them as it is, and named,
    also when the archive is broken. The names after the fifth are only counted
  Git LFS pointers are named and not searched. A file that has more in it than a
    pointer is searched and not named
*/

package source

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const sourceDeadline = 10 * time.Second

const (
	passwordLine   = `password = "xK9mP2vL5nQ8jR3t"`
	lfsPointerFile = "version https://git-lfs.github.com/spec/v1\n" +
		"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24" +
		"d17e2393\nsize 12345\n"
)

func runSource(
	t *testing.T, src Source,
) ([]types.Chunk, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	out := make(chan types.Chunk, 100)
	errCh := make(chan error, 1)
	go func() {
		errCh <- src.Chunks(ctx, out)
		close(out)
	}()

	deadline := time.After(sourceDeadline)
	var chunks []types.Chunk
	for {
		select {
		case c, open := <-out:
			if !open {
				return chunks, <-errCh
			}
			chunks = append(chunks, c)
		case <-deadline:
			t.Fatalf("source still running after %s", sourceDeadline)
		}
	}
}

func collectChunks(
	t *testing.T, src Source,
) []types.Chunk {
	t.Helper()
	chunks, err := runSource(t, src)
	require.NoError(t, err)
	return chunks
}

func writeFile(t *testing.T, content string, path ...string) string {
	t.Helper()
	name := filepath.Join(path...)
	require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o755))
	require.NoError(t, os.WriteFile(name, []byte(content), 0o644))
	return name
}

func filePaths(chunks []types.Chunk) []string {
	paths := make([]string, 0, len(chunks))
	for _, c := range chunks {
		if !slices.Contains(paths, c.FilePath) {
			paths = append(paths, c.FilePath)
		}
	}
	return paths
}

func lineOf(chunks []types.Chunk, text string) int {
	for _, c := range chunks {
		for i, line := range strings.Split(c.Content, "\n") {
			if slices.Contains(strings.Split(line, zeroByte), text) {
				return c.LineStart + i
			}
		}
	}
	return 0
}

func TestDirectoryChunks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "config.py"),
		[]byte(`password = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"`+"\n"),
		0o644,
	))
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "logo.png"),
		[]byte{0x89, 0x50, 0x4E, 0x47},
		0o644,
	))

	src := NewDirectory(dir, 0, nil)
	chunks := collectChunks(t, src)

	require.Len(t, chunks, 1)
	assert.Equal(t, "config.py", chunks[0].FilePath)
	assert.Contains(t, chunks[0].Content, "sk_live_")
	assert.Equal(t, 1, chunks[0].LineStart)
}

func TestDirectoryExcludes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "main.go"),
		[]byte("package main\n"),
		0o644,
	))
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "secret.env"),
		[]byte("API_KEY=test\n"),
		0o644,
	))

	src := NewDirectory(dir, 0, []string{"*.env"})
	chunks := collectChunks(t, src)

	require.Len(t, chunks, 1)
	assert.Equal(t, "main.go", chunks[0].FilePath)
}

func TestDirectorySkipsDotGit(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	gitDir := filepath.Join(dir, ".git", "objects")
	require.NoError(t, os.MkdirAll(gitDir, 0o755)) //nolint:gosec
	require.NoError(t, os.WriteFile(               //nolint:gosec
		filepath.Join(gitDir, "data"),
		[]byte("git internal data\n"),
		0o644,
	))
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "app.go"),
		[]byte("package main\n"),
		0o644,
	))

	src := NewDirectory(dir, 0, nil)
	chunks := collectChunks(t, src)

	require.Len(t, chunks, 1)
	assert.Equal(t, "app.go", chunks[0].FilePath)
}

func TestDirectoryMaxSize(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "small.txt"),
		[]byte("small\n"),
		0o644,
	))
	bigContent := make([]byte, 2*1024*1024)
	for i := range bigContent {
		bigContent[i] = 'x'
	}
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "big.txt"),
		bigContent,
		0o644,
	))

	src := NewDirectory(dir, 1024*1024, nil)
	chunks := collectChunks(t, src)

	require.Len(t, chunks, 1)
	assert.Equal(t, "small.txt", chunks[0].FilePath)
	assert.Equal(t, []string{
		"1 file(s) over the size limit, which --max-size raises: big.txt",
	}, src.NotScanned())
}

func TestDirectoryReadsAFileThatIsExactlyAsLongAsAllowed(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, passwordLine, dir, "app.py")

	for limit, files := range map[int64][]string{
		int64(len(passwordLine)):     {"app.py"},
		int64(len(passwordLine)) - 1: {},
		math.MaxInt64:                {"app.py"},
	} {
		chunks := collectChunks(t, NewDirectory(dir, limit, nil))
		assert.Equal(t, files, filePaths(chunks), limit)
	}
}

func TestDirectoryChunking(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var lines string
	for i := range 120 {
		lines += "line " + string(rune('A'+i%26)) + "\n"
	}
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "long.txt"),
		[]byte(lines),
		0o644,
	))

	src := NewDirectory(dir, 0, nil)
	chunks := collectChunks(t, src)

	require.GreaterOrEqual(t, len(chunks), 2)
	assert.Equal(t, 1, chunks[0].LineStart)
	assert.Equal(t, 51, chunks[1].LineStart)
}

func TestDirectoryLineNumbers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		before string
		want   int
	}{
		"text above":           {"a\nb\nc\n", 4},
		"blank lines above":    {"\n\n\n", 4},
		"windows line endings": {"\r\n\r\n\r\n", 4},
		"blank lines at a chunk start": {
			strings.Repeat("x\n", 50) + "\n\n",
			53,
		},
		"a blank chunk above": {strings.Repeat("\n", 120), 121},
		"a line of 600,000 bytes above": {
			strings.Repeat("x", 600_000) + "\n", 2,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, tc.before+passwordLine+"\n", dir, "app.py")

			chunks := collectChunks(t, NewDirectory(dir, 0, nil))
			assert.Equal(t, tc.want, lineOf(chunks, passwordLine))
		})
	}
}

func TestDirectoryNamedFile(t *testing.T) {
	t.Parallel()

	file := writeFile(t, passwordLine+"\n", t.TempDir(), "config.py")

	chunks := collectChunks(t, NewDirectory(file, 0, nil))
	assert.Equal(t, []string{"config.py"}, filePaths(chunks))

	excluded := NewDirectory(file, 0, []string{"*.py"})
	assert.Empty(t, collectChunks(t, excluded))
}

func TestDirectorySearchesANamedArchive(t *testing.T) {
	t.Parallel()

	archive := storedInAZip(t, passwordLine)
	file := writeFile(t, archive, t.TempDir(), "app.pyz")

	src := NewDirectory(file, 0, nil)
	assert.Contains(t, contents(collectChunks(t, src)), passwordLine)
	assert.Equal(t,
		[]string{"1 " + compressed + ": " + file}, src.NotScanned())
}

func TestDirectoryRejectsUnusablePath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	limit := int64(len(lfsPointerFile))
	tooLong := strings.Repeat("x", len(lfsPointerFile)+1)
	tests := map[string]string{
		"missing":             filepath.Join(dir, "missing"),
		"empty":               "",
		"over the size limit": writeFile(t, tooLong, dir, "big.txt"),
		"on the allowlist":    writeFile(t, "h1:abc", dir, "go.sum"),
		"a Git LFS pointer":   writeFile(t, lfsPointerFile, dir, "dump.sql"),
	}

	for name, path := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			chunks, err := runSource(t, NewDirectory(path, limit, nil))
			require.Error(t, err)
			assert.Contains(t, err.Error(), path)
			assert.Empty(t, chunks)
		})
	}
}

func TestDirectorySkipListAppliesBelowTheRoot(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"vendor", "target", "coverage", "venv", "node_modules",
		"build", "dist", "out",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, passwordLine, dir, name, "a.py")
			writeFile(t, passwordLine, dir, "src", name, "b.py")
			writeFile(t, passwordLine, dir, "src", "c.py")

			below := collectChunks(t, NewDirectory(dir, 0, nil))
			assert.Equal(t, []string{"src/c.py"}, filePaths(below))

			named := NewDirectory(filepath.Join(dir, name), 0, nil)
			assert.Equal(t,
				[]string{"a.py"}, filePaths(collectChunks(t, named)))
		})
	}
}

func TestDirectoryDoesNotReadAllowlistedFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, "sha256:abc\n", dir, "uv.lock")
	writeFile(t, "h1:abc\n", dir, "sub", "go.sum")
	writeFile(t, "x\n", dir, "app.py")

	chunks := collectChunks(t, NewDirectory(dir, 0, nil))
	assert.Equal(t, []string{"app.py"}, filePaths(chunks))
}

func TestDirectoryDoesNotFollowLinks(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()
	credentials := writeFile(t, passwordLine, outside, "credentials")

	dir := t.TempDir()
	writeFile(t, "x\n", dir, "app.py")
	for name, target := range map[string]string{
		"notes.txt": credentials,
		"outside":   outside,
		"dangling":  filepath.Join(dir, "missing"),
		"itself":    filepath.Join(dir, "itself"),
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}

	src := NewDirectory(dir, 0, nil)
	assert.Equal(t, []string{"app.py"}, filePaths(collectChunks(t, src)))
	assert.Empty(t, src.NotScanned())
}

func TestDirectoryFollowsLinkedRoot(t *testing.T) {
	t.Parallel()

	real := t.TempDir()
	file := writeFile(t, passwordLine, real, "app.py")

	links := t.TempDir()
	toDir := filepath.Join(links, "project")
	toFile := filepath.Join(links, "linked.py")
	require.NoError(t, os.Symlink(real, toDir))
	require.NoError(t, os.Symlink(file, toFile))

	chunks := collectChunks(t, NewDirectory(toDir, 0, nil))
	assert.Equal(t, []string{"app.py"}, filePaths(chunks))

	chunks = collectChunks(t, NewDirectory(toFile, 0, nil))
	assert.Equal(t, []string{"linked.py"}, filePaths(chunks))
}

func TestDirectoryContextCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for i := range 10 {
		name := filepath.Join(dir, "file"+string(rune('0'+i))+".txt")
		require.NoError(t, os.WriteFile( //nolint:gosec
			name, []byte("content\n"), 0o644,
		))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	src := NewDirectory(dir, 0, nil)
	out := make(chan types.Chunk, 100)
	err := src.Chunks(ctx, out)
	close(out)

	assert.ErrorIs(t, err, context.Canceled)
}

func TestDirectoryString(t *testing.T) {
	t.Parallel()
	src := NewDirectory("/tmp/test", 0, nil)
	assert.Equal(t, "directory:/tmp/test", src.String())
}

func TestExcludesIgnoreBlankEntries(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.stage("app.py", passwordLine)
	repo.stage("my notes.txt", passwordLine)
	repo.stage("docs/guide.md", passwordLine)

	for name, excludes := range map[string][]string{
		"trailing comma":           {"docs/", ""},
		"trailing comma and space": {"docs/", " "},
		"space after a comma":      {"tests/", " docs/"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, src := range []Source{
				NewDirectory(repo.dir, 0, excludes),
				NewGit(repo.dir, "", "", 0, true, 0, excludes),
			} {
				assert.Equal(t,
					[]string{"app.py", "my notes.txt"},
					filePaths(collectChunks(t, src)))
			}
		})
	}
}

func TestSplitIntoChunks(t *testing.T) {
	t.Parallel()

	var lines []string
	for i := range 120 {
		lines = append(lines, "line "+string(rune('A'+i%26)))
	}
	content := ""
	for i, l := range lines {
		if i > 0 {
			content += "\n"
		}
		content += l
	}

	chunks := splitIntoChunks(content, types.Chunk{
		FilePath: "test.txt", CommitSHA: "abc123", Author: "dev@test.com",
	})

	require.Len(t, chunks, 3)
	assert.Equal(t, 1, chunks[0].LineStart)
	assert.Equal(t, 51, chunks[1].LineStart)
	assert.Equal(t, 101, chunks[2].LineStart)
	assert.Empty(t, chunks[0].Above)
	assert.Equal(t, strings.Join(lines[50-types.LinesAbove:50], "\n"),
		chunks[1].Above)
	assert.Equal(t, strings.Join(lines[100-types.LinesAbove:100], "\n"),
		chunks[2].Above)
	for _, chunk := range chunks {
		assert.Equal(t, "test.txt", chunk.FilePath)
		assert.Equal(t, "abc123", chunk.CommitSHA)
		assert.Equal(t, "dev@test.com", chunk.Author)
	}
}

func TestSplitIntoChunksDropsCarriageReturns(t *testing.T) {
	t.Parallel()
	chunks := splitIntoChunks("a\r\nb\rc\r\n", types.Chunk{})
	require.Len(t, chunks, 1)
	assert.Equal(t, "a\nb\rc\n", chunks[0].Content)
}

func TestSourcesSendAChunkForABlankFile(t *testing.T) {
	t.Parallel()

	for mode, got := range scanEverywhere(t, map[string]string{
		"__init__.py": "", "blank.txt": strings.Repeat("\n", 120),
	}) {
		assert.Len(t, got.chunks, 2, mode)
		assert.Equal(t,
			[]string{"__init__.py", "blank.txt"}, filePaths(got.chunks), mode)
	}
}

type scanned struct {
	chunks     []types.Chunk
	notScanned []string
}

func scanEverywhere(
	t *testing.T, files map[string]string,
) map[string]scanned {
	t.Helper()
	repo := newRepo(t)
	for name, content := range files {
		repo.stage(name, content)
	}

	results := make(map[string]scanned)
	scan := func(mode string, src Source) {
		chunks := collectChunks(t, src)
		results[mode] = scanned{chunks, src.NotScanned()}
	}
	scan("directory", NewDirectory(repo.dir, 0, nil))
	scan("staged", staged(repo.dir))
	repo.git("commit", "--quiet", "--message", "files")
	scan("history", history(repo.dir))
	return results
}

func utf16Text(order binary.AppendByteOrder, text string) string {
	return withoutMark(order, "\ufeff"+text)
}

func withoutMark(order binary.AppendByteOrder, text string) string {
	var encoded []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		encoded = order.AppendUint16(encoded, unit)
	}
	return string(encoded)
}

func TestSourcesReadUTF16(t *testing.T) {
	t.Parallel()

	text := "# Schlüssel\r\n" + passwordLine + "\r\n"
	for mode, got := range scanEverywhere(t, map[string]string{
		"little.ps1":  utf16Text(binary.LittleEndian, text),
		"big.ps1":     utf16Text(binary.BigEndian, text),
		"chinese.txt": utf16Text(binary.LittleEndian, "中文"),
	}) {
		for _, file := range []string{"little.ps1", "big.ps1"} {
			chunks := chunksOf(got.chunks, file)
			assert.Equal(t, 1, lineOf(chunks, "# Schlüssel"), mode+" "+file)
			assert.Equal(t, 2, lineOf(chunks, passwordLine), mode+" "+file)
		}
		assert.Empty(t, got.notScanned, mode)
	}
}

func TestSourcesReadEveryEncodingInAFile(t *testing.T) {
	t.Parallel()

	marked := map[string]string{
		"plain text at the end": utf16Text(
			binary.LittleEndian, "A=1\r\nB=2\r\n",
		) + passwordLine + "\r\n",
		"plain text at the end, big endian": utf16Text(
			binary.BigEndian, "A=1\r\nB=2\r\n",
		) + passwordLine + "\n",
		"plain text in the middle": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + "B=2\r\n" + withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"plain text in the middle, big endian": utf16Text(
			binary.BigEndian, "A=1\r\n",
		) + "B=2\r\n" + withoutMark(binary.BigEndian, passwordLine+"\r\n"),
		"little endian at the end": utf16Text(
			binary.BigEndian, "A=1\r\nB=2\r\n",
		) + withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"little endian behind plain text": utf16Text(
			binary.BigEndian, "A=1\r\n",
		) + "B=2\r\n" + withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"big endian at the end": utf16Text(
			binary.LittleEndian, "A=1\r\nB=2\r\n",
		) + withoutMark(binary.BigEndian, passwordLine),
		"nothing but the mark": littleEndianMark + "\n\n" + passwordLine,
		"nothing but the mark and a zero byte": bigEndianMark + "\n\n" +
			passwordLine + "\n\x00",
	}
	unmarked := map[string]string{
		"UTF-16 at the end": "A=1\nB=2\n" +
			withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"UTF-16 at the end, after an odd length": "A=1\nB=22\n" +
			withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"UTF-16 at the end, big endian": "A=1\nB=2\n" +
			withoutMark(binary.BigEndian, passwordLine),
		"UTF-16 with plain text in it": withoutMark(
			binary.LittleEndian, "A=1\r\n",
		) + "B=2\r\n" + withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"UTF-16": withoutMark(
			binary.LittleEndian, "A=1\r\nB=2\r\n"+passwordLine,
		),
		"UTF-16, big endian": withoutMark(
			binary.BigEndian, "A=1\r\nB=2\r\n"+passwordLine,
		),
	}

	scan := func(files map[string]string) map[string]string {
		notScanned := make(map[string]string)
		for mode, got := range scanEverywhere(t, files) {
			for file := range files {
				chunks := chunksOf(got.chunks, file)
				assert.Equal(t, 3, lineOf(chunks, passwordLine), mode+" "+file)
			}
			notScanned[mode] = strings.Join(got.notScanned, "\n")
		}
		return notScanned
	}
	for mode, notScanned := range scan(marked) {
		assert.Empty(t, notScanned, mode)
	}
	for mode, notScanned := range scan(unmarked) {
		assert.Contains(t, notScanned,
			fmt.Sprintf("%d %s", len(unmarked), binaryFile), mode)
	}
}

func TestDecodeLinesKeepsTwoTextsInALineApart(t *testing.T) {
	t.Parallel()

	const settings = "DB_PASSWORD=xK9mP2vL5nQ8jR3t"
	line := "\x01" + withoutMark(binary.LittleEndian, "APP_NAME=portia") +
		"\x01" + withoutMark(binary.LittleEndian, settings)
	text, _ := decodeLines([]byte(line), nil)
	assert.Contains(t, text, settings+zeroByte)
	assert.Contains(t, text, "APP_NAME=portia")
}

func TestSourcesMarkTextTheyMayHaveMisread(t *testing.T) {
	t.Parallel()

	text := "# Schlüssel\r\n" + passwordLine + "\r\n"
	exact := map[string]string{
		"UTF-8":                 text,
		"Latin-1":               "# Schl\xfcssel\n" + passwordLine,
		"UTF-16, little endian": utf16Text(binary.LittleEndian, text),
		"UTF-16, big endian":    utf16Text(binary.BigEndian, text),
		"UTF-16 that ends in Chinese": utf16Text(
			binary.LittleEndian, text+"# 主机",
		),
		"UTF-16 that ends in Chinese, big endian": utf16Text(
			binary.BigEndian, text+"# 主机",
		),
	}
	for script, comment := range map[string]string{
		"a smiley": "# \U0001f60a", "Serbian": "# Његош", "Punjabi": "# ਗਿਆਨ",
		"Chinese": "# 上海《配置》", "Chinese alone in a line": "上海《配置》",
		"Punjabi and English":          "# ਪੰ settings",
		"Chinese with readable bytes":  "# 主机上的手机上的配置",
		"Japanese with readable bytes": "# その上",
	} {
		for _, lineBreak := range []string{"\n", "\r\n"} {
			lines := comment + lineBreak + passwordLine + lineBreak
			name := fmt.Sprintf("UTF-16 with %s and %q", script, lineBreak)
			exact[name] = utf16Text(binary.LittleEndian, lines)
			exact[name+", big endian"] = utf16Text(binary.BigEndian, lines)
		}
	}
	inexact := map[string]string{
		"a database":            "SQLite format 3\x00" + passwordLine,
		"an archive":            storedInAZip(t, passwordLine),
		"UTF-16 without a mark": withoutMark(binary.LittleEndian, text),
		"plain text behind UTF-16": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + passwordLine + "\n",
		"plain text behind UTF-16, without a line break": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + passwordLine + " ",
		"plain text behind UTF-16, big endian": utf16Text(
			binary.BigEndian, "A=1\r\n",
		) + passwordLine + " ",
		"a short plain line between UTF-16": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + "bcd=2\n" + withoutMark(binary.LittleEndian, passwordLine+"\r\n"),
		"a short plain line between UTF-16, big endian": utf16Text(
			binary.BigEndian, "A=1\r\n",
		) + "bc=2\r\n" + withoutMark(binary.BigEndian, passwordLine+"\r\n"),
		"the other byte order in the last line": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + withoutMark(binary.BigEndian, passwordLine),
		"the other byte order behind plain text": utf16Text(
			binary.LittleEndian, "A=1\r\n",
		) + "B=2\r\n" + withoutMark(binary.BigEndian, passwordLine+"\r\n"),
		"the other byte order in a line without letters": utf16Text(
			binary.BigEndian, "A=1\r\n",
		) + withoutMark(binary.LittleEndian, "# 上海\r\n") +
			withoutMark(binary.BigEndian, passwordLine+"\r\n"),
		"a short line in the other byte order": utf16Text(
			binary.LittleEndian, passwordLine,
		) + withoutMark(binary.BigEndian, "}\r\n"),
		"a short line in the other byte order, big endian": utf16Text(
			binary.BigEndian, passwordLine,
		) + withoutMark(binary.LittleEndian, "}\n"),
	}

	files := maps.Clone(exact)
	maps.Copy(files, inexact)
	for mode, got := range scanEverywhere(t, files) {
		for file := range files {
			_, want := inexact[file]
			chunks := chunksOf(got.chunks, file)
			require.NotEmpty(t, chunks, mode+" "+file)
			for _, c := range chunks {
				assert.Equal(t, want, c.Inexact, mode+" "+file)
			}
		}
	}
}

func TestSourcesReadTextWhateverTheFileIsCalled(t *testing.T) {
	t.Parallel()

	names := []string{
		"backup.zip", "boot.bin", "login.test.js.snap", "notes.pdf",
		"seed.db", "settings.dat", "tool.exe",
	}
	files := make(map[string]string)
	for _, name := range names {
		files[name] = passwordLine
	}
	for mode, got := range scanEverywhere(t, files) {
		assert.Equal(t, names, filePaths(got.chunks), mode)
		assert.Empty(t, got.notScanned, mode)
	}
}

func TestHasLetters(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"p\x00w\x00d\x00=\x00":         true,
		"\x01\x04p\x00w\x00d\x00=\x00": true,
		"p\x00w\x00d\x00":              false,
		"p\x00w\x00\n\x00d\x00=\x00":   false,
		"\x00p\x00w\x00d\x00=\x00":     false,
		"pwd=pwd=":                     false,
		"":                             false,
	} {
		assert.Equal(t, want, hasLetters([]byte(text)), "%q", text)
	}
}

func contents(chunks []types.Chunk) string {
	var content strings.Builder
	for _, c := range chunks {
		content.WriteString(c.Content)
	}
	return content.String()
}

func TestSourcesSearchBinaryFilesAndNameThem(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		".env.swp":        "b0VIM 9.1\x00\x00" + passwordLine + "\x00",
		"backup.tar":      "app.py\x00\x00ustar\x00" + passwordLine + "\x00",
		"installer.run":   passwordLine + strings.Repeat("\n", 9000) + "\x00",
		"message.br":      "\x8b\x0e\x80" + passwordLine + "\x03",
		"sessions.sqlite": "SQLite format 3\x00" + passwordLine + "\x00",
		"strings.wasm": "\x00asm\x01\x00\x00\x00\x38" +
			withoutMark(binary.LittleEndian, passwordLine),
	}
	for mode, got := range scanEverywhere(t, files) {
		for file := range files {
			assert.Contains(t, contents(chunksOf(got.chunks, file)),
				passwordLine, mode+" "+file)
		}
		assert.Equal(t, []string{
			"6 binary file(s), apart from plain text secrets " +
				"with a name next to them or a known format: " +
				".env.swp, backup.tar, installer.run, message.br, " +
				"sessions.sqlite, and 1 more",
		}, got.notScanned, mode)
	}
}

func TestIsBinary(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"":                     false,
		"plain\x01text":        false,
		"Schl\xfcssel plain":   false,
		"Schl\xfcssel\nplain":  false,
		"Schl\xfcssel \x01":    true,
		"\xe2\x83\x88\xa2\x89": true,
		"zero\x00byte":         true,
	} {
		assert.Equal(t, want, isBinary(text), "%q", text)
	}
}

func TestSourcesNameTextTheyCannotRead(t *testing.T) {
	t.Parallel()

	const inEBCDIC = "\xc4\xc2\x6d\xd7\xc1\xe2\xe2\xe6\xd6\xd9\xc4\x7e" +
		"\xa7\xd2\xf9\x94\xd7\xf2\xa5\xd3\xf5\x95\xd8\xf8\x91\xd9\xf3\xa3\x25"
	for mode, got := range scanEverywhere(t, map[string]string{
		"job.cfg": inEBCDIC, "zero.bin": "\x00",
	}) {
		assert.Equal(t,
			[]string{"2 " + binaryFile + ": job.cfg, zero.bin"},
			got.notScanned, mode)
	}
}

func TestSourcesDoNotCallTextBinary(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"overstruck text":         "N\bNA\bAM\bME\bE\n" + passwordLine,
		"German, in Latin-1":      "\x1b[1m\tSchl\xfcssel\x1b[0m\r\n\f" + passwordLine,
		"Japanese, in Shift JIS":  "\x83p\x83X\x83\x8f\x81[\x83h\n" + passwordLine,
		"Russian, in KOI8-R":      "\xd0\xc1\xd2\xcf\xcc\xd8\n" + passwordLine,
		"a byte order mark first": "\xef\xbb\xbf# config\n" + passwordLine,
	}
	for mode, got := range scanEverywhere(t, files) {
		for file := range files {
			assert.Contains(t, contents(chunksOf(got.chunks, file)),
				passwordLine, mode+" "+file)
		}
		assert.Empty(t, got.notScanned, mode)
	}
}

func storedInAZip(t *testing.T, content string) string {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	file, err := writer.CreateHeader(
		&zip.FileHeader{Name: "app.py", Method: zip.Store},
	)
	require.NoError(t, err)
	_, err = file.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return archive.String()
}

func TestSourcesSearchArchivesAndNameThem(t *testing.T) {
	t.Parallel()

	stored := storedInAZip(t, passwordLine)
	files := map[string]string{
		"a.7z":        "7z\xbc\xaf\x27\x1c\x00\x04" + passwordLine,
		"b.bz2":       "BZh51AY&SYts" + passwordLine,
		"c.tgz":       "\x1f\x8b\x08\x08" + passwordLine,
		"d.pdf":       "%PDF-1.7\n" + passwordLine,
		"e.rar":       "Rar!\x1a\x07\x01\x00" + passwordLine,
		"f.tar.xz":    "\xfd7zXZ\x00\x00\x04" + passwordLine,
		"g.log.zst":   "\x28\xb5\x2f\xfd\x04\x58" + passwordLine,
		"h.sql.Z":     "\x1f\x9d\x90" + passwordLine,
		"i.pyz":       stored,
		"partial.zip": stored[:len(stored)-10],
	}
	for mode, got := range scanEverywhere(t, files) {
		for file := range files {
			assert.Contains(t, contents(chunksOf(got.chunks, file)),
				passwordLine, mode+" "+file)
		}
		assert.Equal(t, []string{
			"10 compressed file(s), whose content has to be extracted first: " +
				"a.7z, b.bz2, c.tgz, d.pdf, e.rar, and 5 more",
		}, got.notScanned, mode)
	}
}

func TestSourcesNameGitLFSPointersAndSkipThem(t *testing.T) {
	t.Parallel()

	version, rest, _ := strings.Cut(lfsPointerFile, "oid ")
	for mode, got := range scanEverywhere(t, map[string]string{
		"app.py":   passwordLine,
		"dump.sql": lfsPointerFile,
		"model.pt": version + "ext-0-crypt sha256:" + strings.Repeat("0f", 32) +
			"\noid " + rest,
	}) {
		assert.Equal(t, []string{"app.py"}, filePaths(got.chunks), mode)
		assert.Equal(t, []string{
			"2 Git LFS pointer(s), whose files are stored elsewhere: " +
				"dump.sql, model.pt",
		}, got.notScanned, mode)
	}
}

func TestSourcesSearchWhatIsMoreThanAGitLFSPointer(t *testing.T) {
	t.Parallel()

	version, _, _ := strings.Cut(lfsPointerFile, "oid ")
	files := map[string]string{
		"a line before a pointer":      passwordLine + "\n" + lfsPointerFile,
		"a line behind a pointer":      lfsPointerFile + passwordLine + "\n",
		"a key and a value behind one": lfsPointerFile + "key " + passwordLine,
		"only the first line of one":   version + passwordLine + "\n",
		"a text that quotes one": "This is a pointer:\n\n" + lfsPointerFile +
			"\n" + passwordLine + "\n",
	}
	for mode, got := range scanEverywhere(t, files) {
		for file := range files {
			assert.Contains(t, contents(chunksOf(got.chunks, file)),
				passwordLine, mode+" "+file)
		}
		assert.Empty(t, got.notScanned, mode)
	}
}
