//go:build unix

/*
©AngelaMos | 2026
directory_unix_test.go

Tests for source/directory.go that need Unix permissions or named pipes

Tests:
  A path without read permission is an error when it is the named path
  Unreadable files and directories below it are listed, the rest is scanned
  Excluded and allowlisted paths are not listed as unreadable
  A named pipe is never opened, because opening one blocks until it is written
*/

package source

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func lock(t *testing.T, path string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(path, 0))
	t.Cleanup(func() {
		assert.NoError(t, os.Chmod(path, info.Mode()))
	})
	return path
}

func TestDirectoryRejectsUnreadablePath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, passwordLine, dir, "closed", "a.py")

	for _, path := range []string{
		lock(t, filepath.Join(dir, "closed")),
		lock(t, writeFile(t, passwordLine, dir, "closed.py")),
	} {
		chunks, err := runSource(t, NewDirectory(path, 0, nil))
		require.ErrorIs(t, err, os.ErrPermission)
		assert.Contains(t, err.Error(), path)
		assert.Empty(t, chunks)
	}
}

func TestDirectoryListsUnreadablePaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, passwordLine, dir, "app.py")
	writeFile(t, passwordLine, dir, "data", "a.py")
	writeFile(t, passwordLine, dir, "vendor", "lib", "a.py")
	file := lock(t, writeFile(t, passwordLine, dir, "closed.py"))
	folder := lock(t, filepath.Join(dir, "data"))
	lock(t, filepath.Join(dir, "vendor", "lib"))

	src := NewDirectory(dir, 0, nil)
	assert.Equal(t, []string{"app.py"}, filePaths(collectChunks(t, src)))

	require.Len(t, src.Unreadable(), 2)
	for i, path := range []string{file, folder} {
		require.ErrorIs(t, src.Unreadable()[i], os.ErrPermission)
		assert.Contains(t, src.Unreadable()[i].Error(), path)
	}

	excluding := NewDirectory(dir, 0, []string{"closed.py", "data/"})
	collectChunks(t, excluding)
	assert.Empty(t, excluding.Unreadable())
}

func TestDirectoryNeverOpensNamedPipes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe.txt")
	require.NoError(t, syscall.Mkfifo(pipe, 0o644))

	assert.Empty(t, collectChunks(t, NewDirectory(dir, 0, nil)))

	_, err := runSource(t, NewDirectory(pipe, 0, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), pipe)
}
