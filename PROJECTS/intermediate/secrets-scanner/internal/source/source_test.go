/*
©AngelaMos | 2026
source_test.go

Tests for source/source.go and source/directory.go

Tests:
  Directory source emits chunks for text files, skips binary extensions
  Directory exclude patterns suppress matching files
  Directory skips .git directory automatically
  Max file size limit skips oversized files
  Files longer than 50 lines split into multiple chunks with correct LineStart
  Line numbers stay right after blank lines, CRLF endings, and very long lines
  A named file keeps its name and still honors the exclude patterns
  A path that cannot be scanned is an error, never an empty result
  The skip list and the lock file list apply below the named path, not to it
  Links inside the tree are not followed, a link named as the path is
  Context cancellation propagates from Chunks() as context.Canceled
  Directory String() returns "directory:<path>"
  A blank exclude entry excludes nothing, in a directory and in a repository
  splitIntoChunks produces 50-line windows with correct LineStart offsets
  splitIntoChunks turns CRLF line endings into LF
  isBinaryExt correctly classifies binary and text extension types
*/

package source

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const sourceDeadline = 10 * time.Second

const passwordLine = `password = "xK9mP2vL5nQ8jR3t"`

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
			if line == text {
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
	assert.Equal(t, 1, src.TooLarge())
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

func TestDirectoryRejectsUnusablePath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tests := map[string]string{
		"missing":             filepath.Join(dir, "missing"),
		"empty":               "",
		"over the size limit": writeFile(t, "123456789", dir, "big.txt"),
		"on the allowlist":    writeFile(t, "h1:abc", dir, "go.sum"),
	}

	for name, path := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			chunks, err := runSource(t, NewDirectory(path, 8, nil))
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
	assert.Empty(t, src.Unreadable())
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

func TestSplitIntoChunksEmpty(t *testing.T) {
	t.Parallel()
	assert.Empty(t, splitIntoChunks("", types.Chunk{}))
}

func TestIsBinaryExt(t *testing.T) {
	t.Parallel()

	assert.True(t, isBinaryExt("image.png"))
	assert.True(t, isBinaryExt("data.PDF"))
	assert.True(t, isBinaryExt("app.exe"))
	assert.True(t, isBinaryExt("model.onnx"))
	assert.True(t, isBinaryExt("font.otf"))
	assert.True(t, isBinaryExt("data.parquet"))
	assert.True(t, isBinaryExt("archive.xz"))
	assert.True(t, isBinaryExt("package.deb"))
	assert.True(t, isBinaryExt("movie.mkv"))
	assert.False(t, isBinaryExt("main.go"))
	assert.False(t, isBinaryExt("config.yaml"))
	assert.False(t, isBinaryExt("script.py"))
}
