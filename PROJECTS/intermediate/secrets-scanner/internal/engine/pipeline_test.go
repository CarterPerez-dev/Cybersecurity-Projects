/*
©AngelaMos | 2026
pipeline_test.go

Tests for engine/pipeline.go

Tests:
  Directory scan finds AWS key written to a temp file
  Clean file produces no findings
  At least two of three secrets in one file are detected
  Pre-cancelled context returns an error
  A secret repeated in a file is one finding, at the first line that has it
  So is a secret in a UTF-16 file, and none of its letters is missing, even one
    with the byte of a line feed in it, like 上
  Two scans of the same files report the same findings in the same order
  A secret in several versions of a file is one finding, of the commit that
    added it, even if a later commit has an earlier author date, for the rules
    as well as for the entropy scan
  Commits of a source that does not number them are ordered by date and SHA

The workers finish in a different order each time. A test that depends on the
order scans the same files many times over.
*/

package engine

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

func TestPipelineDirectoryScan(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "config.py"),
		[]byte(`api_key = "AKIAIOSFODNN7EXAMPLE"`+"\n"),
		0o644,
	))
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "clean.go"),
		[]byte("package main\n\nfunc main() {}\n"),
		0o644,
	))

	reg := testRegistry()
	p := NewPipeline(reg)
	src := source.NewDirectory(dir, 0, nil)

	result, err := p.Run(context.Background(), src)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.GreaterOrEqual(t, len(result.Findings), 1)

	found := false
	for _, f := range result.Findings {
		if f.RuleID == "test-aws-key" {
			found = true
			assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", f.Secret)
		}
	}
	assert.True(t, found, "expected to find AWS key")
}

func TestPipelineNoFindings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "main.go"),
		[]byte("package main\n\nfunc main() {}\n"),
		0o644,
	))

	reg := testRegistry()
	p := NewPipeline(reg)
	src := source.NewDirectory(dir, 0, nil)

	result, err := p.Run(context.Background(), src)
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
}

func TestPipelineMultipleSecrets(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile( //nolint:gosec
		filepath.Join(dir, "secrets.env"),
		[]byte(
			`AWS_KEY=AKIAIOSFODNN7EXAMPLE`+"\n"+
				`STRIPE_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc`+"\n"+
				`password = "xK9mP2vL5nQ8jR3t"`+"\n",
		),
		0o644,
	))

	reg := testRegistry()
	p := NewPipeline(reg)
	src := source.NewDirectory(dir, 0, nil)

	result, err := p.Run(context.Background(), src)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(result.Findings), 2)
}

func TestPipelineContextCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for i := range 20 {
		name := "file" + string(rune('A'+i)) + ".txt"
		require.NoError(t, os.WriteFile( //nolint:gosec
			filepath.Join(dir, name),
			[]byte(`AKIAIOSFODNN7EXAMPLE`+"\n"),
			0o644,
		))
	}

	reg := testRegistry()
	p := NewPipeline(reg)
	src := source.NewDirectory(dir, 0, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Run(ctx, src)
	assert.Error(t, err)
}

const (
	racyRuns     = 30
	passwordLine = `password = "xK9mP2vL5nQ8jR3t"` + "\n"
)

func builtinPipeline() *Pipeline {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	return NewPipeline(reg)
}

func findingsOf(
	t *testing.T, p *Pipeline, src source.Source,
) []types.Finding {
	t.Helper()
	result, err := p.Run(context.Background(), src)
	require.NoError(t, err)
	return result.Findings
}

func TestPipelineReportsARepeatedSecretOnceAtItsFirstLine(t *testing.T) {
	t.Parallel()

	const filler = "x = 1\n"
	dir := t.TempDir()
	content := strings.Repeat(filler, 9) + passwordLine +
		strings.Repeat(filler, 499) + passwordLine +
		strings.Repeat(filler, 479) + passwordLine
	for _, name := range []string{"a.py", "b.py"} {
		require.NoError(t, os.WriteFile(
			filepath.Join(dir, name), []byte(content), 0o644,
		))
	}

	p := builtinPipeline()
	for range racyRuns {
		findings := findingsOf(t, p, source.NewDirectory(dir, 0, nil))
		require.Len(t, findings, 2)
		for i, file := range []string{"a.py", "b.py"} {
			require.Equal(t, file, findings[i].FilePath)
			require.Equal(t, 10, findings[i].LineNumber)
		}
	}
}

func TestPipelineReportsASecretInUTF16OnceAndInFull(t *testing.T) {
	t.Parallel()

	const (
		polish  = "Zażółćgęśl99-1234"
		chinese = "Zażółćgęśl99上-1234"
	)
	encode := func(order binary.AppendByteOrder, text string) string {
		var encoded []byte
		for _, unit := range utf16.Encode([]rune(text)) {
			encoded = order.AppendUint16(encoded, unit)
		}
		return string(encoded)
	}
	little, big := binary.LittleEndian, binary.BigEndian

	tests := map[string]struct {
		content string
		secret  string
		line    int
	}{
		"little endian": {
			encode(little, "\ufeff# 上\r\nDB_PASSWORD="+chinese+"\r\n"),
			chinese, 2,
		},
		"big endian": {
			encode(big, "\ufeff# 上\r\nDB_PASSWORD="+chinese+"\r\n"),
			chinese, 2,
		},
		"behind a plain line of an odd length": {
			encode(little, "\ufeff") + "B=2\r\n" +
				encode(little, "DB_PASSWORD="+polish+"\r\n"),
			polish, 2,
		},
		"behind a plain line without a line break in UTF-16": {
			encode(little, "\ufeffA=1\r\n") + "BC=2\r\n" +
				encode(little, "DB_PASSWORD="+polish+"\r\n"),
			polish, 2,
		},
		"behind the other byte order": {
			encode(big, "\ufeffA=1\r\n") +
				encode(little, "DB_PASSWORD="+polish+"\r\n"),
			polish, 2,
		},
		"without a byte order mark": {
			encode(little, "A=1\r\nDB_PASSWORD="+chinese+"\r\n"), chinese, 2,
		},
		"big endian, without a byte order mark": {
			encode(big, "A=1\r\nDB_PASSWORD="+chinese+"\r\n"), chinese, 2,
		},
		"big endian, without a mark or a line break at the end": {
			encode(big, "A=1\r\nDB_PASSWORD="+polish), polish, 2,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(
				filepath.Join(dir, ".env"), []byte(tc.content), 0o644,
			))

			p := builtinPipeline()
			for range racyRuns {
				findings := findingsOf(t, p, source.NewDirectory(dir, 0, nil))
				require.Len(t, findings, 1)
				require.Equal(t, tc.secret, findings[0].Secret)
				require.Equal(t, tc.line, findings[0].LineNumber)
			}
		})
	}
}

func TestPipelineReportsFindingsInAFixedOrder(t *testing.T) {
	t.Parallel()

	fixtures := filepath.Join("..", "..", "testdata", "fixtures")
	p := builtinPipeline()
	first := findingsOf(t, p, source.NewDirectory(fixtures, 0, nil))
	require.Greater(t, len(first), 2)

	for range racyRuns {
		again := findingsOf(t, p, source.NewDirectory(fixtures, 0, nil))
		require.Equal(t, first, again)
	}
}

type chunkList []types.Chunk

func (l chunkList) String() string { return "chunks" }

func (l chunkList) NotScanned() []string { return nil }

func (l chunkList) Chunks(
	ctx context.Context, out chan<- types.Chunk,
) error {
	for _, chunk := range l {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- chunk:
		}
	}
	return nil
}

func TestPipelineOrdersCommitsWithoutAnIndexByDate(t *testing.T) {
	t.Parallel()

	version := func(sha string, day int) types.Chunk {
		return types.Chunk{
			Content: passwordLine, FilePath: "app.py", LineStart: 1,
			CommitSHA:  sha,
			CommitDate: time.Date(2024, 1, day, 0, 0, 0, 0, time.UTC),
		}
	}
	p := builtinPipeline()
	for range racyRuns {
		findings := findingsOf(t, p, chunkList{
			version("d", 3), version("c", 2), version("a", 9), version("b", 2),
		})
		require.Len(t, findings, 1)
		require.Equal(t, "b", findings[0].CommitSHA)
	}
}

func TestPipelineNamesTheCommitThatAddedASecret(t *testing.T) {
	t.Parallel()

	for rule, line := range map[string]string{
		"generic-password":   passwordLine,
		rules.EntropyRule.ID: "MASTER_KEY=Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S\n",
	} {
		t.Run(rule, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			commit := committer(t, dir)
			commit("carol", 1, 1, "x = 1\n")
			commit("alice", 5, 5, "x = 1\n"+line)
			commit("rebased-by-bob", 3, 6, "x = 1\n"+line+"y = 2\n")
			commit("carol", 7, 7, line+"y = 2\n")

			p := builtinPipeline()
			for range racyRuns {
				findings := findingsOf(
					t, p, source.NewGit(dir, "", "", 0, false, 0, nil),
				)
				require.Len(t, findings, 1)
				require.Equal(t, rule, findings[0].RuleID)
				require.Equal(t, "alice@corp.test", findings[0].Author)
				require.Equal(t, 2, findings[0].LineNumber)
			}
		})
	}
}

func committer(
	t *testing.T, dir string,
) func(author string, written, committed int, content string) {
	t.Helper()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	tree, err := repo.Worktree()
	require.NoError(t, err)

	return func(author string, written, committed int, content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(
			filepath.Join(dir, "app.py"), []byte(content), 0o644,
		))
		_, err := tree.Add("app.py")
		require.NoError(t, err)
		signature := func(day int) *object.Signature {
			return &object.Signature{
				Name: author, Email: author + "@corp.test",
				When: time.Date(2024, 1, day, 0, 0, 0, 0, time.UTC),
			}
		}
		_, err = tree.Commit("edit", &git.CommitOptions{
			Author: signature(written), Committer: signature(committed),
		})
		require.NoError(t, err)
	}
}
