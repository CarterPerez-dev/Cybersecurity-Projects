/*
©AngelaMos | 2026
source.go

Source interface for scanner content providers, and what they share

Defines the Source interface: Chunks sends text chunks on a channel for the
pipeline to consume. The two implementations are Directory (filesystem walk)
and Git (commit history or staged index). Both cut their content with
splitIntoChunks, so a finding gets the same line number from either one, and
both ask isSkipped which files are not worth reading: binary files, those on the
global path allowlist, and what the user excluded.

Neither of them reads a file over the size limit. TooLarge counts the files that
the last scan left out for that reason alone, because the user did not ask for
it. A higher limit has to get every file in that number scanned.

A blank exclude pattern is ignored. An empty string is part of every path, so
the end of "vendor/," would exclude the whole tree.

Connects to:
  source/directory.go - implements Source
  source/git.go - implements Source
  engine/pipeline.go - accepts a Source to begin scanning
  cli/scan.go - constructs a Directory source
  cli/git.go - constructs a Git source
*/

package source

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const linesPerChunk = 50

type Source interface {
	Chunks(ctx context.Context, out chan<- types.Chunk) error
	TooLarge() int
	String() string
}

func isSkipped(path string, excludes []string) bool {
	return isBinaryExt(path) || isAllowlisted(path) ||
		isExcluded(path, excludes)
}

func isExcluded(path string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if matched, _ := filepath.Match( //nolint:errcheck
			pattern, filepath.Base(path),
		); matched {
			return true
		}
		if strings.Contains(path, pattern) {
			return true
		}
	}
	return false
}

func splitIntoChunks(content string, origin types.Chunk) []types.Chunk {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(content, "\n")
	var chunks []types.Chunk

	for i := 0; i < len(lines); i += linesPerChunk {
		end := min(i+linesPerChunk, len(lines))

		chunk := origin
		chunk.Content = strings.Join(lines[i:end], "\n")
		chunk.LineStart = i + 1
		if strings.TrimSpace(chunk.Content) == "" {
			continue
		}

		chunks = append(chunks, chunk)
	}

	return chunks
}

func sendChunks(
	ctx context.Context,
	out chan<- types.Chunk,
	chunks []types.Chunk,
) error {
	for _, chunk := range chunks {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- chunk:
		}
	}
	return nil
}
