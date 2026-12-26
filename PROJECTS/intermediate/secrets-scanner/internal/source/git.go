/*
©AngelaMos | 2026
git.go

Git history and staged-index scanner

Opens a git repository with go-git and streams 50-line chunks from either the
commit history or the staging area. RepoPath can be any directory inside of a
repository, a linked worktree, or a bare repository.

History mode selects the commits of the target branch (or HEAD) within the
Since and Depth limits. It walks them parents first and sends every version of
a file once, with the commit that added it. A commit whose parents were not
selected is sent in full, so a secret that is still in the tree is found however
few commits are scanned. Its author is left out: nothing here tells what the
commit changed from what it took over.

The commits of a shallow clone end where the clone does. Their parents are not
followed, even if some are left over from an earlier fetch, because the parents
of those can be missing.

Staged mode compares the index with HEAD and sends the blobs that differ. The
working tree has no part in it: what is not staged is not committed either. A
hook gets the index to look at from git in GIT_INDEX_FILE. For "git commit -a"
that is a temporary one, and .git/index still has the state before it.

The walk reads Tree.Entries itself. The tree walker of go-git ends without an
error when a directory is missing from the object database, and fails on file
names that git accepts, such as the "Icon\r" of a macOS folder. An object that
cannot be read is an error here, because an incomplete scan reads like a clean
one. A directory that was seen before is not read again, so a commit costs as
much as it changed.

Key exports:
  Git - scanner with RepoPath, Branch, Since, Depth, StagedOnly fields
  NewGit - constructs a Git source with defaults applied

Connects to:
  source/source.go - implements the Source interface, shares its chunking and
    the choice of files to skip
  engine/pipeline.go - receives Chunk values with the commit fields populated
  cli/git.go - creates a Git source and passes it to the pipeline
*/

package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/index"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	binarySniffLength = 8000
	indexFileVariable = "GIT_INDEX_FILE"
)

type Git struct {
	RepoPath   string
	Branch     string
	Since      string
	Depth      int
	StagedOnly bool
	MaxSize    int64
	Excludes   []string

	tooLarge map[string]bool
}

func NewGit(
	repoPath string,
	branch string,
	since string,
	depth int,
	stagedOnly bool,
	maxSize int64,
	excludes []string,
) *Git {
	if maxSize <= 0 {
		maxSize = defaultMaxFileSize
	}
	return &Git{
		RepoPath:   repoPath,
		Branch:     branch,
		Since:      since,
		Depth:      depth,
		StagedOnly: stagedOnly,
		MaxSize:    maxSize,
		Excludes:   excludes,
	}
}

func (g *Git) String() string {
	return "git:" + g.RepoPath
}

func (g *Git) TooLarge() int {
	return len(g.tooLarge)
}

func (g *Git) Chunks(
	ctx context.Context, out chan<- types.Chunk,
) error {
	g.tooLarge = make(map[string]bool)

	since, err := parseSince(g.Since)
	if err != nil {
		return err
	}

	repo, err := openRepository(g.RepoPath)
	if err != nil {
		return fmt.Errorf("open repository: %w", err)
	}

	if g.StagedOnly {
		return g.scanStaged(ctx, repo, out)
	}
	return g.scanHistory(ctx, repo, since, out)
}

func parseSince(since string) (time.Time, error) {
	if since == "" {
		return time.Time{}, nil
	}
	date, err := time.Parse(time.DateOnly, since)
	if err != nil {
		return time.Time{}, fmt.Errorf(
			"since: %q is not a date like 2024-01-31", since,
		)
	}
	return date, nil
}

func openRepository(path string) (*git.Repository, error) {
	repo, err := git.PlainOpenWithOptions(
		path, &git.PlainOpenOptions{EnableDotGitCommonDir: true},
	)
	if !errors.Is(err, git.ErrRepositoryNotExists) {
		return repo, err
	}

	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	return git.PlainOpenWithOptions(path, &git.PlainOpenOptions{
		DetectDotGit:          true,
		EnableDotGitCommonDir: true,
	})
}

func (g *Git) scanStaged(
	ctx context.Context,
	repo *git.Repository,
	out chan<- types.Chunk,
) error {
	committed, err := committedVersions(ctx, repo)
	if err != nil {
		return err
	}

	idx, err := readIndex(repo)
	if err != nil {
		return fmt.Errorf("read index: %w", err)
	}

	for _, entry := range idx.Entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		file := version{path: entry.Name, hash: entry.Hash}
		if entry.Mode == filemode.Submodule || committed[file] {
			continue
		}

		content, err := g.read(repo, file)
		if err != nil {
			return err
		}
		if err := sendChunks(ctx, out, splitIntoChunks(
			content, types.Chunk{FilePath: file.path},
		)); err != nil {
			return err
		}
	}

	return nil
}

func readIndex(repo *git.Repository) (*index.Index, error) {
	path := os.Getenv(indexFileVariable)
	if path == "" {
		return repo.Storer.Index()
	}
	if tree, err := repo.Worktree(); err == nil && !filepath.IsAbs(path) {
		path = filepath.Join(tree.Filesystem.Root(), path)
	}

	file, err := os.Open(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck

	idx := &index.Index{}
	if err := index.NewDecoder(file).Decode(idx); err != nil {
		return nil, err
	}
	return idx, nil
}

func committedVersions(
	ctx context.Context, repo *git.Repository,
) (versions, error) {
	committed := make(versions)
	head, err := repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return committed, nil
	}
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD: %w", err)
	}

	c, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, fmt.Errorf("read commit %s: %w", head.Hash(), err)
	}
	ignore := func(version) error { return nil }
	err = committed.addTree(ctx, repo, c.TreeHash, "", ignore)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", c.Hash, err)
	}
	return committed, nil
}

func (g *Git) scanHistory(
	ctx context.Context,
	repo *git.Repository,
	since time.Time,
	out chan<- types.Chunk,
) error {
	commits, err := g.selectCommits(ctx, repo, since)
	if err != nil {
		return err
	}

	sent := make(versions)
	walked := make(map[plumbing.Hash]bool, len(commits))
	notWalked := func(hash plumbing.Hash) bool { return !walked[hash] }
	for i, c := range parentsFirst(commits) {
		origin := types.Chunk{
			CommitSHA:   c.hash.String(),
			CommitIndex: i,
			CommitDate:  c.date,
		}
		if !slices.ContainsFunc(c.parents, notWalked) {
			origin.Author = c.author
		}
		walked[c.hash] = true

		err := sent.addTree(ctx, repo, c.tree, "", func(file version) error {
			content, err := g.read(repo, file)
			if err != nil || isBinary(content) {
				return err
			}
			origin.FilePath = file.path
			return sendChunks(ctx, out, splitIntoChunks(content, origin))
		})
		if err != nil {
			return fmt.Errorf("commit %s: %w", c.hash, err)
		}
	}
	return nil
}

func (g *Git) read(
	repo *git.Repository, file version,
) (string, error) {
	if isSkipped(file.path, g.Excludes) {
		return "", nil
	}

	blob, err := repo.BlobObject(file.hash)
	if err != nil {
		return "", fmt.Errorf("read %q: %w", file.path, err)
	}
	if blob.Size > g.MaxSize {
		g.tooLarge[file.path] = true
		return "", nil
	}

	content, err := readBlob(blob)
	if err != nil {
		return "", fmt.Errorf("read %q: %w", file.path, err)
	}
	return content, nil
}

type commit struct {
	hash    plumbing.Hash
	tree    plumbing.Hash
	parents []plumbing.Hash
	author  string
	date    time.Time
}

func (g *Git) selectCommits(
	ctx context.Context, repo *git.Repository, since time.Time,
) ([]*commit, error) {
	ref, err := g.resolveRef(repo)
	if err != nil {
		return nil, err
	}
	shallow, err := repo.Storer.Shallow()
	if err != nil {
		return nil, fmt.Errorf("read shallow commits: %w", err)
	}

	var selected []*commit
	var queue []*object.Commit
	queued := make(map[plumbing.Hash]bool)
	next := []plumbing.Hash{ref.Hash()}
	for g.Depth <= 0 || len(selected) < g.Depth {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		for _, hash := range next {
			if queued[hash] {
				continue
			}
			queued[hash] = true
			c, err := repo.CommitObject(hash)
			if err != nil {
				return nil, fmt.Errorf("read commit %s: %w", hash, err)
			}
			at, _ := slices.BinarySearchFunc(queue, c, compareDates)
			queue = slices.Insert(queue, at, c)
		}
		if len(queue) == 0 {
			break
		}

		newest := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if !newest.Committer.When.Before(since) {
			selected = append(selected, &commit{
				hash:    newest.Hash,
				tree:    newest.TreeHash,
				parents: newest.ParentHashes,
				author:  newest.Author.Email,
				date:    newest.Author.When,
			})
		}

		next = newest.ParentHashes
		if slices.Contains(shallow, newest.Hash) {
			next = nil
		}
	}
	return selected, nil
}

func compareDates(a, b *object.Commit) int {
	return a.Committer.When.Compare(b.Committer.When)
}

func parentsFirst(newestFirst []*commit) []*commit {
	waiting := make(map[plumbing.Hash]*commit, len(newestFirst))
	for _, c := range newestFirst {
		waiting[c.hash] = c
	}

	var stack []*commit
	push := func(hash plumbing.Hash) bool {
		c, ok := waiting[hash]
		if ok {
			delete(waiting, hash)
			stack = append(stack, c)
		}
		return ok
	}

	ordered := make([]*commit, 0, len(newestFirst))
	for _, c := range slices.Backward(newestFirst) {
		push(c.hash)
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			if slices.ContainsFunc(top.parents, push) {
				continue
			}
			stack = stack[:len(stack)-1]
			ordered = append(ordered, top)
		}
	}
	return ordered
}

type version struct {
	path string
	hash plumbing.Hash
}

type versions map[version]bool

func (seen versions) addTree(
	ctx context.Context,
	repo *git.Repository,
	hash plumbing.Hash,
	dir string,
	visit func(version) error,
) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	tree, err := repo.TreeObject(hash)
	if err != nil {
		return fmt.Errorf("read directory %q: %w", "./"+dir, err)
	}

	for _, entry := range tree.Entries {
		v := version{path: dir + entry.Name, hash: entry.Hash}
		if entry.Mode == filemode.Submodule || seen[v] {
			continue
		}
		seen[v] = true

		if entry.Mode == filemode.Dir {
			err = seen.addTree(ctx, repo, v.hash, v.path+"/", visit)
		} else {
			err = visit(v)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *Git) resolveRef(
	repo *git.Repository,
) (*plumbing.Reference, error) {
	if g.Branch != "" {
		ref, err := repo.Reference(
			plumbing.NewBranchReferenceName(g.Branch),
			true,
		)
		if err != nil {
			return nil, fmt.Errorf(
				"resolve branch %s: %w", g.Branch, err,
			)
		}
		return ref, nil
	}

	ref, err := repo.Head()
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD: %w", err)
	}
	return ref, nil
}

func isBinary(content string) bool {
	return strings.Contains(
		content[:min(len(content), binarySniffLength)], "\x00",
	)
}

func readBlob(blob *object.Blob) (string, error) {
	reader, err := blob.Reader()
	if err != nil {
		return "", err
	}
	defer reader.Close() //nolint:errcheck

	data, err := io.ReadAll(reader)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
