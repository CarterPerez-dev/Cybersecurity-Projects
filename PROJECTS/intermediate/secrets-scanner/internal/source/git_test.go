/*
©AngelaMos | 2026
git_test.go

Tests for source/git.go

Every repository is made by the git command, because clones, linked worktrees,
and the index have to look the way git leaves them. The commands get an
environment of their own, so neither the settings of the user nor a hook that
runs the tests can reach into them.

Tests:
  Each version of a file is sent once, with the commit and author that added it
  Versions that were changed or deleted later are still sent
  The author stays right when the clock of a committer was wrong
  Depth, since, and branch select commits, and the oldest one is sent in full
  Depth selects the same commits as git does when branches were merged
  A commit whose parents were not selected is sent without its author, who may
    not have written what is in it
  A date that is not in the form YYYY-MM-DD is an error
  Shallow clones are scanned up to the last commit they have, and what came
    before is named as not scanned, unless the user did not ask for it
  A scan of a shallow clone that names nothing got the same as a scan of the
    complete repository, whatever its depth and date, also after a merge, as
    long as no clock was wrong. It names nothing if the clone has every commit,
    even if git lists one as the end of the clone whose parents are there by way
    of another branch
  Staged mode sends what differs from HEAD, and ignores the working tree and
    files that were only announced with --intent-to-add
  Submodules are named and not scanned, in a staged scan only if they changed,
    and not at all if they are excluded
  The repository is found from a subdirectory, a link, and a linked worktree
  A bare repository is opened itself, not the repository around it
  A path that does not exist is an error, even inside a repository
  Every object that cannot be read is an error that names it
  File names with control characters are sent like any other
  Excluded files, files on the path allowlist, and files over the size limit
    are skipped, and only the last ones are named
  Context cancellation propagates from Chunks() as context.Canceled
  Git String() returns "git:<path>"
*/

package source

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

func TestMain(m *testing.M) {
	if err := os.Unsetenv(indexFileVariable); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

type testRepo struct {
	t      *testing.T
	dir    string
	author string
	day    int
}

func newRepo(t *testing.T) *testRepo {
	t.Helper()
	repo := &testRepo{t: t, dir: t.TempDir(), author: "alice", day: 1}
	repo.git("init", "--quiet", "--initial-branch=main")
	return repo
}

func (r *testRepo) git(args ...string) string {
	r.t.Helper()
	date := fmt.Sprintf("2024-01-%02dT12:00:00Z", r.day)
	email := r.author + "@corp.test"

	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=" + r.author,
		"GIT_AUTHOR_EMAIL=" + email,
		"GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=" + r.author,
		"GIT_COMMITTER_EMAIL=" + email,
		"GIT_COMMITTER_DATE=" + date,
	}
	output, err := cmd.CombinedOutput()
	require.NoError(r.t, err, "git %v: %s", args, output)
	return strings.TrimSpace(string(output))
}

func (r *testRepo) stage(name, content string) {
	r.t.Helper()
	writeFile(r.t, content, r.dir, name)
	r.git("add", "--", name)
}

func (r *testRepo) commit(author string, day int, name, content string) string {
	r.t.Helper()
	r.author, r.day = author, day
	r.stage(name, content)
	r.git("commit", "--quiet", "--message", name)
	return r.git("rev-parse", "HEAD")
}

func (r *testRepo) clone(options ...string) *testRepo {
	r.t.Helper()
	copied := *r
	copied.dir = r.t.TempDir()
	copied.git(slices.Concat(
		[]string{"clone", "--quiet"}, options, []string{"file://" + r.dir, "."},
	)...)
	return &copied
}

func (r *testRepo) deleteObject(name string) {
	r.t.Helper()
	hash := r.git("rev-parse", name)
	require.NoError(r.t, os.Remove(
		filepath.Join(r.dir, ".git", "objects", hash[:2], hash[2:]),
	))
}

func history(dir string) *Git {
	return NewGit(dir, "", "", 0, false, 0, nil)
}

func staged(dir string) *Git {
	return NewGit(dir, "", "", 0, true, 0, nil)
}

func chunksOf(chunks []types.Chunk, path string) []types.Chunk {
	return slices.DeleteFunc(slices.Clone(chunks), func(c types.Chunk) bool {
		return c.FilePath != path
	})
}

func commitsOf(chunks []types.Chunk) []string {
	var commits []string
	for _, c := range chunks {
		if !slices.Contains(commits, c.CommitSHA) {
			commits = append(commits, c.CommitSHA)
		}
	}
	return commits
}

func TestGitSendsEachVersionOnceFromTheCommitThatAddedIt(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	first := repo.commit("alice", 1, "app/config.py", passwordLine)
	for day := range 4 {
		repo.commit("bob", 2+day, "README.md", strings.Repeat("x\n", day+1))
	}
	edited := repo.commit("carol", 9, "app/config.py", "# moved to the vault")

	chunks := chunksOf(collectChunks(t, history(repo.dir)), "app/config.py")

	require.Len(t, chunks, 2)
	assert.Equal(t, passwordLine, chunks[0].Content)
	assert.Equal(t, first, chunks[0].CommitSHA)
	assert.Equal(t, "alice@corp.test", chunks[0].Author)
	assert.Equal(t, 1, chunks[0].CommitDate.Day())
	assert.Equal(t, edited, chunks[1].CommitSHA)
	assert.Equal(t, "carol@corp.test", chunks[1].Author)
}

func TestGitSendsFilesThatWereDeletedLater(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	added := repo.commit("alice", 1, ".env", passwordLine)
	repo.git("rm", "--quiet", ".env")
	repo.commit("bob", 2, "README.md", "x")

	chunks := chunksOf(collectChunks(t, history(repo.dir)), ".env")
	require.Len(t, chunks, 1)
	assert.Equal(t, added, chunks[0].CommitSHA)
	assert.Equal(t, "alice@corp.test", chunks[0].Author)
}

func TestGitNamesTheRightAuthorWhenAClockWasWrong(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("carol", 1, "README.md", "x")
	added := repo.commit("alice", 10, "app.py", passwordLine)
	repo.git("switch", "--quiet", "--create", "slow-clock")
	repo.commit("bob", 5, "bob.txt", "bob")
	repo.git("switch", "--quiet", "main")
	repo.commit("carol", 12, "carol.txt", "carol")
	repo.day = 13
	repo.git("merge", "--quiet", "--message", "merge", "slow-clock")

	chunks := chunksOf(collectChunks(t, history(repo.dir)), "app.py")
	require.Len(t, chunks, 1)
	assert.Equal(t, added, chunks[0].CommitSHA)
	assert.Equal(t, "alice@corp.test", chunks[0].Author)
}

func TestGitSelectsCommits(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	commits := make([]string, 5)
	for i := range commits {
		commits[i] = repo.commit(
			"alice", i+1, fmt.Sprintf("%d.txt", i), strings.Repeat("x", i+1),
		)
	}
	repo.git("switch", "--quiet", "--create", "feature", commits[1])
	feature := repo.commit("bob", 9, "feature.txt", "feature")
	repo.git("switch", "--quiet", "main")

	tests := map[string]struct {
		src     *Git
		commits []string
		files   []string
	}{
		"everything": {
			history(repo.dir), commits,
			[]string{"0.txt", "1.txt", "2.txt", "3.txt", "4.txt"},
		},
		"depth 2": {
			NewGit(repo.dir, "", "", 2, false, 0, nil), commits[3:],
			[]string{"0.txt", "1.txt", "2.txt", "3.txt", "4.txt"},
		},
		"depth beyond the first commit": {
			NewGit(repo.dir, "", "", 99, false, 0, nil), commits,
			[]string{"0.txt", "1.txt", "2.txt", "3.txt", "4.txt"},
		},
		"since a day with a commit": {
			NewGit(repo.dir, "", "2024-01-03", 0, false, 0, nil), commits[2:],
			[]string{"0.txt", "1.txt", "2.txt", "3.txt", "4.txt"},
		},
		"since and depth": {
			NewGit(repo.dir, "", "2024-01-03", 1, false, 0, nil), commits[4:],
			[]string{"0.txt", "1.txt", "2.txt", "3.txt", "4.txt"},
		},
		"since after the last commit": {
			NewGit(repo.dir, "", "2024-02-01", 0, false, 0, nil), nil, nil,
		},
		"branch": {
			NewGit(repo.dir, "feature", "", 0, false, 0, nil),
			[]string{commits[0], commits[1], feature},
			[]string{"0.txt", "1.txt", "feature.txt"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			chunks := collectChunks(t, tc.src)
			assert.Equal(t, tc.commits, commitsOf(chunks))
			assert.ElementsMatch(t, tc.files, filePaths(chunks))
		})
	}
}

func TestGitDepthSelectsTheNewestCommitsOfAllBranches(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "1.txt", "1")
	repo.git("branch", "feature")
	repo.commit("alice", 3, "3.txt", "3")
	repo.commit("alice", 5, "5.txt", "5")
	repo.git("switch", "--quiet", "feature")
	repo.commit("bob", 2, "2.txt", "2")
	repo.commit("bob", 4, "4.txt", "4")
	repo.git("switch", "--quiet", "main")
	repo.day = 6
	repo.git("merge", "--quiet", "--message", "merge", "feature")
	merge := repo.git("rev-parse", "HEAD")

	for depth := 1; depth <= 6; depth++ {
		commits := commitsOf(collectChunks(t, NewGit(
			repo.dir, "", "", depth, false, 0, nil,
		)))
		if !slices.Contains(commits, merge) {
			commits = append(commits, merge)
		}
		want := repo.git("rev-list", fmt.Sprintf("-%d", depth), "HEAD")
		assert.ElementsMatch(t, strings.Fields(want), commits, depth)
	}
}

func TestGitNamesNoAuthorWhereTheHistoryIsCutOff(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "app.py", passwordLine)
	repo.commit("bob", 2, "app.py", passwordLine+"\n# a comment")
	repo.commit("carol", 3, "new.py", "x = 1")

	complete := []string{
		"app.py alice@corp.test", "app.py bob@corp.test",
		"new.py carol@corp.test",
	}
	lastTwo := []string{"app.py ", "new.py carol@corp.test"}
	last := []string{"app.py ", "new.py "}

	tests := map[string]struct {
		src     *Git
		authors []string
	}{
		"nowhere":     {history(repo.dir), complete},
		"by depth":    {NewGit(repo.dir, "", "", 2, false, 0, nil), lastTwo},
		"by one more": {NewGit(repo.dir, "", "", 1, false, 0, nil), last},
		"by since": {
			NewGit(repo.dir, "", "2024-01-02", 0, false, 0, nil), lastTwo,
		},
		"by a shallow clone": {
			history(repo.clone("--depth", "2").dir), lastTwo,
		},
		"by a clone as deep as the history": {
			history(repo.clone("--depth", "3").dir), complete,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var authors []string
			for _, c := range collectChunks(t, tc.src) {
				authors = append(authors, c.FilePath+" "+c.Author)
			}
			assert.Equal(t, tc.authors, authors)
		})
	}
}

func TestGitRejectsADateItCannotRead(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "app.py", passwordLine)

	for _, since := range []string{"2024-1-5", "yesterday", "02/04/2024"} {
		for _, stagedOnly := range []bool{false, true} {
			chunks, err := runSource(t, NewGit(
				repo.dir, "", since, 0, stagedOnly, 0, nil,
			))
			require.Error(t, err)
			assert.Contains(t, err.Error(), since)
			assert.Empty(t, chunks)
		}
	}
}

func TestGitShallowClone(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	all := []string{
		repo.commit("alice", 1, "1.txt", "1"),
		repo.commit("alice", 2, "2.txt", "2"),
		repo.commit("alice", 3, "app.py", passwordLine),
		repo.commit("bob", 4, "4.txt", "4"),
	}
	lastTwo, last := all[2:], all[3:]
	cutOff := []string{shallowClone}

	tests := map[string]struct {
		cloneDepth string
		depth      int
		since      string
		commits    []string
		notScanned []string
	}{
		"one commit":                 {"1", 0, "", last, cutOff},
		"one commit, depth 1":        {"1", 1, "", last, nil},
		"two commits":                {"2", 0, "", lastTwo, cutOff},
		"two commits, depth 1":       {"2", 1, "", last, nil},
		"two commits, depth 2":       {"2", 2, "", lastTwo, nil},
		"two commits, larger depth":  {"2", 9, "", lastTwo, cutOff},
		"two commits, since before":  {"2", 0, "2024-01-02", lastTwo, cutOff},
		"two commits, since the end": {"2", 0, "2024-01-04", last, nil},
		"every commit there is":      {"4", 0, "", all, nil},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clone := repo.clone("--depth", tc.cloneDepth)
			src := NewGit(clone.dir, "", tc.since, tc.depth, false, 0, nil)
			chunks := collectChunks(t, src)
			assert.Equal(t, tc.commits, commitsOf(chunks))
			assert.Contains(t, filePaths(chunks), "app.py")
			assert.Equal(t, tc.notScanned, src.NotScanned())
		})
	}
}

func TestGitShallowCloneSaysWhenItLacksACommitThatWasAskedFor(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "1.txt", "1")
	repo.git("switch", "--quiet", "--create", "feature")
	repo.commit("bob", 2, "2.txt", "2")
	repo.git("switch", "--quiet", "main")
	cutOff := repo.commit("alice", 10, "app.py", passwordLine)
	repo.git("rm", "--quiet", "app.py")
	repo.commit("alice", 11, "11.txt", "11")
	repo.day = 12
	repo.git("merge", "--quiet", "--message", "merge", "feature")

	const complete = 3
	shallow, err := os.ReadFile(filepath.Join(
		repo.clone("--depth", fmt.Sprint(complete)).dir, ".git", "shallow",
	))
	require.NoError(t, err)
	require.Contains(t, string(shallow), cutOff)

	type limits struct {
		depth int
		since string
	}
	var tests []limits
	for depth := range 8 {
		tests = append(tests, limits{depth: depth})
	}
	for day := range 12 {
		tests = append(tests, limits{since: fmt.Sprintf("2024-01-%02d", day+1)})
	}
	scan := func(repo *testRepo, limit limits) ([]types.Chunk, []string) {
		src := NewGit(repo.dir, "", limit.since, limit.depth, false, 0, nil)
		return collectChunks(t, src), src.NotScanned()
	}

	for depth := 1; depth <= complete; depth++ {
		clone := repo.clone("--depth", fmt.Sprint(depth))
		for _, limit := range tests {
			label := fmt.Sprintf("clone %d, scan %+v", depth, limit)
			chunks, notScanned := scan(clone, limit)
			if len(notScanned) == 0 {
				all, _ := scan(repo, limit)
				assert.Equal(t, all, chunks, label)
			}
			if depth == complete || limit.depth > 0 && limit.depth <= depth {
				assert.Empty(t, notScanned, label)
			}
		}
	}
}

func TestGitShallowCloneOfAMerge(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "README.md", "x")
	secret := repo.commit("alice", 2, "app.py", passwordLine)
	repo.git("branch", "feature")
	repo.git("rm", "--quiet", "app.py")
	repo.commit("bob", 3, "main-1.txt", "1")
	repo.commit("bob", 4, "main-2.txt", "2")
	repo.git("switch", "--quiet", "feature")
	repo.git("rm", "--quiet", "app.py")
	repo.commit("carol", 5, "feature.txt", "3")
	repo.git("switch", "--quiet", "main")
	repo.day = 6
	repo.git("merge", "--quiet", "--message", "merge", "feature")

	clone := repo.clone("--depth", "3")
	require.Len(t, strings.Fields(clone.git("rev-list", "HEAD")), 5)

	chunks := chunksOf(collectChunks(t, history(clone.dir)), "app.py")
	require.Len(t, chunks, 1)
	assert.Equal(t, secret, chunks[0].CommitSHA)
}

func TestGitShallowCloneWithLeftoverCommits(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	oldest := repo.commit("alice", 1, "1.txt", "1")
	repo.commit("alice", 2, "2.txt", "2")
	head := repo.commit("alice", 3, "app.py", passwordLine)
	writeFile(t, head+"\n", repo.dir, ".git", "shallow")
	repo.deleteObject(oldest)
	require.Equal(t, head, repo.git("rev-list", "HEAD"))

	src := history(repo.dir)
	for range 2 {
		chunks := collectChunks(t, src)
		assert.Equal(t, []string{head}, commitsOf(chunks))
		assert.Contains(t, filePaths(chunks), "app.py")
		assert.Equal(t, []string{shallowClone}, src.NotScanned())
	}
}

func TestGitStagedOnly(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.stage("before-the-first-commit.py", passwordLine)
	assert.Equal(t,
		[]string{"before-the-first-commit.py"},
		filePaths(collectChunks(t, staged(repo.dir))))

	repo.stage("legacy.py", passwordLine)
	repo.stage("old-name.py", passwordLine)
	repo.stage("script.py", passwordLine)
	repo.commit("alice", 1, "notes.txt", "a")
	assert.Empty(t, collectChunks(t, staged(repo.dir)))

	repo.stage("added.txt", "added")
	repo.stage("notes.txt", "staged")
	writeFile(t, "not staged", repo.dir, "notes.txt")
	writeFile(t, "not staged", repo.dir, "legacy.py")
	writeFile(t, "untracked", repo.dir, "untracked.txt")
	writeFile(t, "untracked", repo.dir, "control\x7f.txt")
	writeFile(t, "announced", repo.dir, "announced.txt")
	repo.git("add", "--intent-to-add", "announced.txt")
	repo.git("update-index", "--chmod=+x", "script.py")
	repo.git("mv", "old-name.py", "new-name.py")

	chunks := collectChunks(t, staged(repo.dir))
	assert.Equal(t,
		[]string{"added.txt", "new-name.py", "notes.txt"}, filePaths(chunks))
	assert.Equal(t, "staged", chunksOf(chunks, "notes.txt")[0].Content)
	assert.Empty(t, chunks[0].CommitSHA)
	assert.Empty(t, chunks[0].Author)
}

func TestGitNamesSubmodulesAndSkipsThem(t *testing.T) {
	t.Parallel()

	library := newRepo(t)
	library.commit("alice", 1, "library.py", "x = 1")
	repo := newRepo(t)
	repo.commit("alice", 1, "app.py", "x = 1")
	repo.git("-c", "protocol.file.allow=always",
		"submodule", "--quiet", "add", library.dir, "library")
	notScanned := []string{
		"1 submodule(s), which are repositories of their own: library",
	}

	src := staged(repo.dir)
	assert.Equal(t, []string{".gitmodules"}, filePaths(collectChunks(t, src)))
	assert.Equal(t, notScanned, src.NotScanned())

	repo.git("commit", "--quiet", "--message", "add the library")
	src = history(repo.dir)
	assert.ElementsMatch(t,
		[]string{".gitmodules", "app.py"}, filePaths(collectChunks(t, src)))
	assert.Equal(t, notScanned, src.NotScanned())

	src = staged(repo.dir)
	assert.Empty(t, collectChunks(t, src))
	assert.Empty(t, src.NotScanned())

	src = NewGit(repo.dir, "", "", 0, false, 0, []string{"library"})
	collectChunks(t, src)
	assert.Empty(t, src.NotScanned())
}

func TestGitFindsTheRepository(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "services/api/app.py", passwordLine)
	repo.stage("services/api/new.py", passwordLine)

	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(
		filepath.Join(repo.dir, "services", "api"), link,
	))
	bare := filepath.Join(t.TempDir(), "mirror.git")
	repo.git("clone", "--quiet", "--mirror", repo.dir, bare)

	worktree := *repo
	worktree.dir = filepath.Join(t.TempDir(), "worktree")
	repo.git("worktree", "add", "--quiet", worktree.dir)
	worktree.stage("services/api/new.py", passwordLine)

	for name, dir := range map[string]string{
		"at its root":               repo.dir,
		"from a subdirectory":       filepath.Join(repo.dir, "services", "api"),
		"through a link":            link,
		"in a linked worktree":      worktree.dir,
		"below a linked worktree":   filepath.Join(worktree.dir, "services"),
		"in its .git directory":     filepath.Join(repo.dir, ".git"),
		"in a bare clone of itself": bare,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t,
				[]string{"services/api/app.py"},
				filePaths(collectChunks(t, history(dir))))
			if dir == bare {
				return
			}
			assert.Equal(t,
				[]string{"services/api/new.py"},
				filePaths(collectChunks(t, staged(dir))))
		})
	}
}

func TestGitPrefersABareRepositoryOverTheOneAroundIt(t *testing.T) {
	t.Parallel()

	inner := newRepo(t)
	inner.commit("alice", 1, "inner.py", passwordLine)
	outer := newRepo(t)
	outer.commit("alice", 1, "outer.py", "x = 1")
	bare := filepath.Join(outer.dir, "backup", "inner.git")
	outer.git("clone", "--quiet", "--bare", inner.dir, bare)

	assert.Equal(t,
		[]string{"inner.py"}, filePaths(collectChunks(t, history(bare))))
}

func TestGitRejectsAPathWithoutARepository(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "app.py", passwordLine)

	for name, path := range map[string]string{
		"mistyped, inside a repository": filepath.Join(repo.dir, "typo"),
		"a file":                        filepath.Join(repo.dir, "app.py"),
		"outside of any repository":     "/",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, src := range []*Git{history(path), staged(path)} {
				chunks, err := runSource(t, src)
				require.Error(t, err)
				assert.Empty(t, chunks)
			}
		})
	}
}

func TestGitFailsWhenAnObjectIsMissing(t *testing.T) {
	t.Parallel()

	committed := func(t *testing.T) *testRepo {
		repo := newRepo(t)
		repo.stage("app/a.py", passwordLine)
		repo.commit("alice", 1, "z.txt", "z")
		repo.commit("bob", 2, "z.txt", "zz")
		return repo
	}

	tests := map[string]struct {
		object string
		src    func(dir string) *Git
		commit string
		path   string
	}{
		"file":           {"HEAD~:app/a.py", history, "HEAD~", `"app/a.py"`},
		"directory":      {"HEAD~:app", history, "HEAD~", `"./app/"`},
		"root directory": {"HEAD~^{tree}", history, "HEAD~", `"./"`},
		"commit":         {"HEAD~", history, "HEAD~", ""},
		"directory of HEAD, staged": {
			"HEAD:app", staged, "HEAD", `"./app/"`,
		},
		"staged file": {":new.py", staged, "", `"new.py"`},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := committed(t)
			repo.stage("new.py", passwordLine+"\n")
			commit := ""
			if tc.commit != "" {
				commit = repo.git("rev-parse", tc.commit)
			}
			repo.deleteObject(tc.object)

			_, err := runSource(t, tc.src(repo.dir))
			require.Error(t, err)
			assert.Contains(t, err.Error(), commit)
			assert.Contains(t, err.Error(), tc.path)
		})
	}
}

func TestGitFailsOnPartialClones(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "app/config.py", passwordLine)
	repo.git("config", "uploadpack.allowFilter", "true")

	for _, filter := range []string{"tree:0", "tree:1", "blob:none"} {
		t.Run(filter, func(t *testing.T) {
			t.Parallel()
			clone := repo.clone("--no-checkout", "--filter="+filter)
			_, err := runSource(t, history(clone.dir))
			assert.Error(t, err)
		})
	}
}

func TestGitReadsFileNamesWithControlCharacters(t *testing.T) {
	t.Parallel()

	const icon = "Icon\r"
	repo := newRepo(t)
	repo.stage("folder/"+icon, "icon")
	repo.commit("alice", 1, "app.py", passwordLine)
	repo.git("rm", "--quiet", "folder/"+icon)
	repo.commit("alice", 2, "README.md", "x")

	assert.ElementsMatch(t,
		[]string{"folder/" + icon, "app.py", "README.md"},
		filePaths(collectChunks(t, history(repo.dir))))

	repo.commit("alice", 3, icon, "icon")
	repo.stage("new\x1b.py", passwordLine)
	assert.Equal(t,
		[]string{"new\x1b.py"},
		filePaths(collectChunks(t, staged(repo.dir))))
}

func TestGitSkipsFiles(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.stage("app.py", "x = 1")
	repo.stage("app_test.py", "x = 1")
	repo.stage("docs/guide.md", "guide")
	repo.stage("logo.png", "png")
	repo.stage("uv.lock", "sha256:abc")
	repo.stage("large.txt", strings.Repeat("x", 65))
	for _, skipped := range []string{
		"large_test.py", "large.PNG", "package-lock.json", "vendor/large.js",
	} {
		repo.stage(skipped, strings.Repeat("x", 65))
	}
	notScanned := []string{
		"1 file(s) over the size limit, which --max-size raises: large.txt",
	}

	excludes := []string{"*_test.py", "docs/"}
	stagedScan := NewGit(repo.dir, "", "", 0, true, 64, excludes)
	assert.Equal(t,
		[]string{"app.py"}, filePaths(collectChunks(t, stagedScan)))
	assert.Equal(t, notScanned, stagedScan.NotScanned())

	repo.git("commit", "--quiet", "--message", "files")
	repo.stage("large.txt", strings.Repeat("y", 65))
	repo.git("commit", "--quiet", "--message", "another version")
	historyScan := NewGit(repo.dir, "", "", 0, false, 64, excludes)
	assert.Equal(t,
		[]string{"app.py"}, filePaths(collectChunks(t, historyScan)))
	assert.Equal(t, notScanned, historyScan.NotScanned())
}

func TestGitContextCancel(t *testing.T) {
	t.Parallel()

	repo := newRepo(t)
	repo.commit("alice", 1, "app.py", passwordLine)
	repo.stage("new.py", passwordLine)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, src := range []*Git{history(repo.dir), staged(repo.dir)} {
		out := make(chan types.Chunk, 100)
		require.ErrorIs(t, src.Chunks(ctx, out), context.Canceled)
		assert.Empty(t, out)
	}
}

func TestGitString(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "git:/tmp/repo", history("/tmp/repo").String())
}
