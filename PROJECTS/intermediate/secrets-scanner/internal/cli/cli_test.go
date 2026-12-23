/*
©AngelaMos | 2026
cli_test.go

End-to-end tests for the portia command line

Runs the test binary itself as the portia command, so every test goes through
argument parsing, config loading, the pipeline, the reporters, and the real
exit code. Lookups use a proxy address that refuses connections, so no test
contacts the HIBP service. The git command makes the repositories, since go-git
refuses some of the file names that git accepts.

Tests:
  Every documented command starts and exits 0
  JSON and SARIF reports are the only thing written to stdout, both with
    stderr on a character device, where the spinner runs, and on a pipe, where
    it does not
  A signal ends a report that nobody reads
  A path that cannot be scanned is an error with exit code 1 and no report
  Unreadable files are named on stderr and do not stop the scan
  A named archive is searched for what it stores in plain text, with a warning
  No format shows a part of a short password that has an @ in it
  Every format says what was not scanned, and so does stderr, and neither of
    them does after a complete scan
  Files over the size limit are counted and named on stderr
  A scan that reads no file says so on stderr and in every format. A blank file
    counts as one that was read
  A build directory is only scanned if it is named, and then with the minified
    files in it
  A scan of the staged files or of recent commits is complete without any, and
    only stderr mentions it
  The rules and allowlist sections of the config file decide what is reported
  Unknown rule IDs, invalid patterns, and unusable stopwords stop the scan
  Unknown formats, bad dates, negative numbers, and config files that are
    missing or do not parse are errors, on the command line and in the file
  A flag on the command line wins over the config file, also if it says 0,
    false, or nothing
  init, pyproject, and config rules work next to a config file that does not
    parse, and init replaces a pyproject.toml like that
  Colors are off with --no-color and with no_color in the config file, also for
    the message about a config that cannot be read and for commands without one
  A comma at the end of --exclude excludes nothing
  The git command finds the repository from a subdirectory
  A staged scan in a pre-commit hook sees what git is about to commit, also
    when "git commit --all" or "git commit <path>" stages it on the way
  Control characters from files, file names, and config files are printed as
    text
  config rules lists every ID the config file accepts
  config show prints the selected rules and the allowlist
  Failed HIBP lookups are counted apart and explained without the hash prefix,
    with a warning for each reason
*/

package cli

import (
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fatih/color"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	runAsCLI     = "PORTIA_TEST_RUN_AS_CLI"
	refusedProxy = "http://127.0.0.1:9"
	passwordLine = `password = "xK9mP2vL5nQ8jR3t"` + "\n"
	brokenZip    = "PK\x03\x04\x14\x00"
	hideCursor   = "\x1b[?25l"
)

func TestMain(m *testing.M) {
	if os.Getenv(runAsCLI) != "" {
		Execute()
		return
	}
	os.Exit(m.Run())
}

type cliResult struct {
	stdout string
	stderr string
	code   int
}

func portiaCommand(
	t *testing.T, dir string, args ...string,
) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)

	cmd := exec.Command(self, args...)
	cmd.Dir = dir
	cmd.Env = []string{
		runAsCLI + "=1",
		"HOME=" + t.TempDir(),
		"HTTPS_PROXY=" + refusedProxy,
	}
	return cmd
}

func portia(t *testing.T, dir string, args ...string) cliResult {
	t.Helper()
	return outcomeOf(t, portiaCommand(t, dir, args...))
}

func outcomeOf(t *testing.T, cmd *exec.Cmd) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cliResult{
		stdout: stdout.String(),
		stderr: stderr.String(),
		code:   cmd.ProcessState.ExitCode(),
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	return dir
}

func git(t *testing.T, dir string, day int, args ...string) {
	t.Helper()
	date := fmt.Sprintf("2024-01-%02dT12:00:00Z", day)
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_COMMITTER_DATE=" + date,
	}
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, output)
}

func commitAll(t *testing.T, dir string) {
	t.Helper()
	git(t, dir, 1, "init", "--quiet")
	git(t, dir, 1, "add", "--all")
	git(t, dir, 1, "commit", "--quiet", "--message", "initial")
}

func commitVersions(t *testing.T, count int) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, 1, "init", "--quiet")
	for i := range count {
		line := fmt.Sprintf("password = \"xK9mP2vL5nQ8jR%02d\"\n", i)
		require.NoError(t, os.WriteFile(
			filepath.Join(dir, "app.py"), []byte(line), 0o644,
		))
		git(t, dir, i+1, "add", "app.py")
		git(t, dir, i+1, "commit", "--quiet", "--message", "new password")
	}
	return dir
}

func TestDocumentedCommandsStart(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		args []string
		want string
	}{
		"no arguments":  {nil, "Usage:"},
		"help":          {[]string{"--help"}, "Usage:"},
		"scan help":     {[]string{"scan", "--help"}, "Usage:"},
		"scan":          {[]string{"scan", "."}, "1 secret(s) detected"},
		"git":           {[]string{"git", "."}, "1 secret(s) detected"},
		"init":          {[]string{"init"}, "Created .portia.toml"},
		"pyproject":     {[]string{"pyproject"}, "Created pyproject.toml"},
		"config rules":  {[]string{"config", "rules"}, "detection rules"},
		"config show":   {[]string{"config", "show"}, "Active Configuration"},
		"long flag set": {[]string{"scan", "--no-color", "-v", "."}, "Files:"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{"app.py": passwordLine})
			commitAll(t, dir)

			got := portia(t, dir, tc.args...)
			assert.Equal(t, 0, got.code, "stderr: %.200s", got.stderr)
			assert.Contains(t, got.stdout, tc.want)
		})
	}
}

func TestMachineReadableReportsOwnStdout(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{"app.py": passwordLine})
	commitAll(t, dir)

	for _, command := range []string{"scan", "git"} {
		for format, key := range map[string]string{
			"json": "findings", "sarif": "runs",
		} {
			for _, extra := range []string{"--verbose", "--hibp", ""} {
				args := []string{command, "--format", format}
				if extra != "" {
					args = append(args, extra)
				}

				t.Run(strings.Join(args, " "), func(t *testing.T) {
					t.Parallel()

					piped := portia(t, dir, args...)
					assertJSONDocument(t, key, []byte(piped.stdout))
					assert.Contains(t, piped.stderr, "Secrets scanner")
					assert.NotContains(t, piped.stderr, hideCursor)

					cmd := portiaCommand(t, dir, args...)
					cmd.Stderr = characterDevice(t)
					stdout, err := cmd.Output()
					require.NoError(t, err)
					assertJSONDocument(t, key, stdout)
				})
			}
		}
	}
}

func TestASignalEndsAReportThatNobodyReads(t *testing.T) {
	t.Parallel()

	const deadline = 20 * time.Second
	var passwords strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&passwords, "password = \"xK9mP2vL5nQ8j%03d\"\n", i)
	}
	dir := writeTree(t, map[string]string{"app.py": passwords.String()})

	for _, sent := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sent.String(), func(t *testing.T) {
			t.Parallel()
			if signal.Ignored(sent) {
				t.Skip("a process that starts with a signal ignored stays so")
			}

			cmd := portiaCommand(t, dir, "scan", ".")
			report, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			_, err = io.ReadFull(report, make([]byte, 1))
			require.NoError(t, err)

			require.NoError(t, cmd.Process.Signal(sent))
			killer := time.AfterFunc(deadline, func() {
				assert.NoError(t, cmd.Process.Kill())
			})
			defer killer.Stop()
			require.Error(t, cmd.Wait())
			assert.Equal(t,
				"signal: "+sent.String(), cmd.ProcessState.String())
		})
	}
}

func characterDevice(t *testing.T) *os.File {
	t.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, null.Close()) })
	return null
}

func TestScanFailsWhenThePathCannotBeScanned(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"app.py": passwordLine,
		"dump.sql": "version https://git-lfs.github.com/spec/v1\n" +
			"oid sha256:" + strings.Repeat("0f", 32) + "\nsize 9\n",
	})
	tests := map[string][]string{
		"missing":             {"scan", "./does-not-exist"},
		"missing, as json":    {"scan", "-f", "json", "./does-not-exist"},
		"over the size limit": {"scan", "--max-size", "8", "app.py"},
		"a Git LFS pointer":   {"scan", "./dump.sql"},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := portia(t, dir, args...)
			assert.Equal(t, 1, got.code)
			assert.Empty(t, got.stdout)
			assert.Contains(t, got.stderr, args[len(args)-1])
		})
	}
}

func TestScanNamesUnreadableFiles(t *testing.T) {
	t.Parallel()
	if os.Geteuid() < 1 {
		t.Skip("needs a user that file permissions apply to")
	}

	dir := writeTree(t, map[string]string{
		"app.py": passwordLine, "closed.py": passwordLine,
	})
	require.NoError(t, os.Chmod(filepath.Join(dir, "closed.py"), 0))

	got := portia(t, dir, "scan", ".")
	assert.Equal(t, 0, got.code)
	assert.Contains(t, got.stdout, "1 secret(s) detected")
	assert.Contains(t, got.stderr, "closed.py: permission denied")
}

func TestScanReportsWhatANamedArchiveStoresInPlainText(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"app.pyz": brokenZip + passwordLine, "app.whl": brokenZip,
	})
	for name, verdict := range map[string]string{
		"app.pyz": "1 secret(s) detected",
		"app.whl": "No secrets detected in what was scanned",
	} {
		got := portia(t, dir, "scan", name)
		assert.Equal(t, 0, got.code, got.stderr)
		assert.Contains(t, got.stdout, verdict)
		assert.Contains(t, got.stderr, "not scanned: 1 compressed file(s)")
	}
}

func TestReportsHideAPasswordWithAnAtSignInAConnectionString(t *testing.T) {
	t.Parallel()

	const password = "Zk3v@Q9xLm2Rt"
	dir := writeTree(t, map[string]string{
		"Db.java": `String url = "jdbc:sqlserver://localhost:1433;` +
			`databaseName=test;user=sa;password=` + password + `";` + "\n",
	})
	for format, found := range map[string]string{
		"terminal": "1 secret(s) detected",
		"json":     `"total_findings": 1`,
		"sarif":    `"startLine": 1`,
	} {
		got := portia(t, dir, "scan", "--format", format, ".")
		assert.Equal(t, 0, got.code, got.stderr)
		assert.Contains(t, got.stdout, found, format)
		for i := range len(password) - 2 {
			assert.NotContains(t, got.stdout, password[i:i+3], format)
		}
	}
}

func TestEveryReportSaysWhatWasNotScanned(t *testing.T) {
	t.Parallel()

	const warning = "not scanned: 1 compressed file(s), " +
		"whose content has to be extracted first: backup.zip"
	incomplete := writeTree(t, map[string]string{
		"app.py": "x = 1\n", "backup.zip": brokenZip,
	})
	commitAll(t, incomplete)
	complete := writeTree(t, map[string]string{"app.py": "x = 1\n"})
	commitAll(t, complete)

	for _, command := range []string{"scan", "git"} {
		for format, inReport := range map[string]string{
			"terminal": "No secrets detected in what was scanned",
			"json":     warning,
			"sarif":    warning,
		} {
			t.Run(command+" "+format, func(t *testing.T) {
				t.Parallel()
				got := portia(t, incomplete, command, "--format", format)
				assert.Equal(t, 0, got.code, got.stderr)
				assert.Contains(t, got.stderr, warning)
				assert.Contains(t, got.stdout, inReport)

				got = portia(t, complete, command, "--format", format)
				assert.Equal(t, 0, got.code, got.stderr)
				assert.NotContains(t, got.stderr, "not scanned")
				assert.NotContains(t, got.stdout, "scanned")
			})
		}
	}
}

func TestScanCountsFilesOverTheSizeLimit(t *testing.T) {
	t.Parallel()

	const notice = "not scanned: 2 file(s) over the size limit, " +
		"which --max-size raises: a.sql, b.sql"
	dir := writeTree(t, map[string]string{
		"app.py": passwordLine,
		"a.sql":  strings.Repeat("x", 100), "b.sql": strings.Repeat("x", 100),
	})

	limited := portia(t, dir, "scan", "--max-size", "99", ".")
	assert.Contains(t, limited.stdout, "1 secret(s) detected")
	assert.Contains(t, limited.stderr, notice)
	assert.NotContains(t, portia(t, dir, "scan", ".").stderr, "size limit")
}

func TestScanSaysWhenNoFileWasScanned(t *testing.T) {
	t.Parallel()

	const notice = "no files were scanned"
	dir := writeTree(t, map[string]string{"vendor/app.py": passwordLine})

	for format, inReport := range map[string]string{
		"terminal": "No secrets detected in what was scanned",
		"json":     notice,
		"sarif":    notice,
	} {
		got := portia(t, dir, "scan", "--format", format, ".")
		assert.Equal(t, 0, got.code, format)
		assert.Contains(t, got.stderr, notice, format)
		assert.Contains(t, got.stdout, inReport, format)
	}

	named := portia(t, dir, "scan", "vendor")
	assert.Contains(t, named.stdout, "1 secret(s) detected")
	assert.NotContains(t, named.stderr, notice)

	blank := writeTree(t, map[string]string{"__init__.py": ""})
	got := portia(t, blank, "scan", "--format", "json", ".")
	assert.Contains(t, got.stdout, `"total_files": 1`)
	assert.NotContains(t, got.stdout, "warnings")
	assert.NotContains(t, got.stderr, notice)
}

func TestABuildDirectoryIsScannedWhenItIsNamed(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"index.html": "<title>App</title>\n",
		"dist/app.min.js": `a={accessKeyId:"AKIAQWERTYUIOPASDFGH",` +
			`password:"xK9mP2vL5nQ8jR3t"}`,
	})
	for path, verdict := range map[string]string{
		".":               "No secrets detected",
		"dist":            "2 secret(s) detected",
		"dist/app.min.js": "2 secret(s) detected",
	} {
		got := portia(t, dir, "scan", path)
		assert.Equal(t, 0, got.code, got.stderr)
		assert.Contains(t, got.stdout, verdict, path)
	}
}

func TestAScanForChangesIsCompleteWithoutAny(t *testing.T) {
	t.Parallel()

	const added, staged, since = "added/", "--staged", "--since=2024-02-01"
	for name, tc := range map[string]struct {
		file string
		flag string
		read int
	}{
		"a deleted file":    {"", staged, 0},
		"a blank file":      {added + "__init__.py", staged, 1},
		"a lock file":       {added + "uv.lock", staged, 0},
		"no recent commits": {"", since, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{
				"app.py": "x = 1\n", "old.py": passwordLine,
			})
			commitAll(t, dir)
			git(t, dir, 1, "rm", "--quiet", "old.py")
			if tc.file != "" {
				path := filepath.Join(dir, tc.file)
				require.NoError(t, os.Mkdir(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, nil, 0o644))
				git(t, dir, 1, "add", tc.file)
			}

			got := portia(t, dir, "git", tc.flag, "--format", "json")
			assert.Equal(t, 0, got.code, got.stderr)
			assert.Contains(t, got.stdout,
				fmt.Sprintf(`"total_files": %d`, tc.read))
			assert.NotContains(t, got.stdout, "warnings")
			assert.Equal(t, tc.read == 0,
				strings.Contains(got.stderr, noFiles), got.stderr)
		})
	}
}

func TestConfigSelectsRulesAndAllowlist(t *testing.T) {
	t.Parallel()

	const (
		found      = "1 secret(s) detected"
		clean      = "No secrets detected"
		randomLine = "ZED_ID=Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S\n"
	)

	tests := map[string]struct {
		line   string
		config string
		want   string
	}{
		"password, no config": {passwordLine, "", found},
		"entropy, no config":  {randomLine, "", found},
		"allowlist.paths": {
			passwordLine, "[allowlist]\npaths = [\"test/fixtures/\"]", clean,
		},
		"allowlist.paths, other path": {
			passwordLine, "[allowlist]\npaths = [\"^docs/\"]", found,
		},
		"allowlist.values": {
			passwordLine,
			"[allowlist]\nvalues = [\"^xK9mP2vL5nQ8jR3t$\"]",
			clean,
		},
		"allowlist.values, other value": {
			passwordLine, "[allowlist]\nvalues = [\"^xK9m$\"]", found,
		},
		"allowlist.stopwords": {
			passwordLine, "[allowlist]\nstopwords = [\"p2vl\"]", clean,
		},
		"allowlist on an entropy finding": {
			randomLine, "[allowlist]\nvalues = [\"Zk3vQ9xLm2Rt7Yb8\"]", clean,
		},
		"rules.disable on the entropy rule": {
			randomLine, "[rules]\ndisable = [\"high-entropy-string\"]", clean,
		},
		"rules.enable another rule": {
			passwordLine, "[rules]\nenable = [\"aws-access-key-id\"]", clean,
		},
		"rules.enable turns the entropy rule off": {
			randomLine, "[rules]\nenable = [\"generic-password\"]", clean,
		},
		"rules.enable this rule": {
			passwordLine, "[rules]\nenable = [\"generic-password\"]", found,
		},
		"rules.enable the entropy rule": {
			randomLine, "[rules]\nenable = [\"high-entropy-string\"]", found,
		},
		"rules.disable wins over rules.enable": {
			passwordLine,
			"[rules]\nenable = [\"generic-password\"]\n" +
				"disable = [\"generic-password\"]",
			clean,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{
				"test/fixtures/app.py": tc.line,
				"portia.toml":          tc.config,
			})
			got := portia(t, dir,
				"scan", "--config", "portia.toml", "--exclude", ".toml", ".")
			assert.Equal(t, 0, got.code, got.stderr)
			assert.Contains(t, got.stdout, tc.want)
		})
	}
}

func TestConfigMistakesStopTheScan(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		config string
		want   string
	}{
		"glob instead of a regular expression": {
			"[allowlist]\npaths = [\"*.test.js\"]", `"*.test.js"`,
		},
		"invalid value pattern": {
			"[allowlist]\nvalues = [\"abc(\"]", `"abc("`,
		},
		"empty pattern that would match everything": {
			"[allowlist]\nvalues = [\"\"]", "allowlist.values",
		},
		"stopword too short to be used": {
			"[allowlist]\nstopwords = [\"dev\"]", `"dev"`,
		},
		"unknown rule to disable": {
			"[rules]\ndisable = [\"generic-pasword\"]", `"generic-pasword"`,
		},
		"unknown rule to enable": {
			"[rules]\nenable = [\"aws-key\"]", `"aws-key"`,
		},
		"misspelled setting": {
			"[scan]\nexclude = [\"docs/\"]", "scan.exclude",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{
				"app.py": passwordLine, ".portia.toml": tc.config,
			})
			commitAll(t, dir)
			for _, command := range []string{"scan", "git"} {
				got := portia(t, dir, command, ".")
				assert.Equal(t, 1, got.code)
				assert.Empty(t, got.stdout)
				assert.Contains(t, got.stderr, tc.want)
			}
		})
	}
}

func TestInvalidValuesAreErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		config string
		args   []string
		want   string
	}{
		"since without zeros": {
			args: []string{"git", "--since", "2024-1-5"}, want: `"2024-1-5"`,
		},
		"since in words": {
			args: []string{"git", "--since", "yesterday"}, want: `"yesterday"`,
		},
		"since in the config file": {
			config: "[scan]\nsince = \"01/05/2024\"",
			args:   []string{"git"}, want: `"01/05/2024"`,
		},
		"negative depth": {
			args: []string{"git", "--depth", "-1"}, want: "-1",
		},
		"negative depth in the config file": {
			config: "[scan]\ndepth = -3", args: []string{"git"}, want: "-3",
		},
		"negative size": {
			args: []string{"scan", "--max-size", "-5"}, want: "-5",
		},
		"negative size in the config file": {
			config: "[scan]\nmax_file_size = -7",
			args:   []string{"git"}, want: "-7",
		},
		"format in capitals": {
			args: []string{"scan", "--format", "JSON"}, want: `"JSON"`,
		},
		"unknown format in the config file": {
			config: "[output]\nformat = \"xml\"",
			args:   []string{"git"}, want: `"xml"`,
		},
		"missing config file": {
			args: []string{"scan", "--config", "missing.toml"},
			want: "missing.toml",
		},
		"config file that does not parse": {
			config: "[scan", args: []string{"scan"}, want: ".portia.toml",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := commitVersions(t, 1)
			require.NoError(t, os.WriteFile(
				filepath.Join(dir, ".portia.toml"), []byte(tc.config), 0o644,
			))

			got := portia(t, dir, tc.args...)
			assert.Equal(t, 1, got.code)
			assert.Empty(t, got.stdout)
			assert.Contains(t, got.stderr, tc.want)
		})
	}
}

func TestCommandsThatNeedNoConfigIgnoreABrokenOne(t *testing.T) {
	t.Parallel()

	const template = "[project]\nname = {{ cookiecutter.slug }}\n"
	tests := map[string]struct {
		broken string
		args   []string
		want   string
	}{
		"init": {
			"pyproject.toml", []string{"init"}, "Created .portia.toml",
		},
		"pyproject": {
			".portia.toml", []string{"pyproject"}, "Created pyproject.toml",
		},
		"config rules": {
			"pyproject.toml", []string{"config", "rules"}, "detection rules",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{tc.broken: template})
			got := portia(t, dir, tc.args...)
			assert.Equal(t, 0, got.code, got.stderr)
			assert.Contains(t, got.stdout, tc.want)
		})
	}
}

func TestInitMakesUpForAPyprojectThatDoesNotParse(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"app.py": passwordLine, "pyproject.toml": "name = {{ slug }}\n",
	})
	assert.Equal(t, 1, portia(t, dir, "scan", ".").code)
	assert.Equal(t, 0, portia(t, dir, "init").code)

	got := portia(t, dir, "scan", ".")
	assert.Equal(t, 0, got.code, got.stderr)
	assert.Contains(t, got.stdout, "1 secret(s) detected")
}

func TestFlagsOverrideTheConfigFile(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		config  string
		command []string
		effect  string
		flag    string
	}{
		"depth": {
			"[scan]\ndepth = 2",
			[]string{"git"},
			"2 secret(s) detected", "--depth=0",
		},
		"since": {
			"[scan]\nsince = \"2024-01-04\"",
			[]string{"git"},
			"2 secret(s) detected", "--since=",
		},
		"max-size": {
			"[scan]\nmax_file_size = 8",
			[]string{"git"},
			"No secrets detected", "--max-size=100",
		},
		"exclude": {
			"[scan]\nexcludes = [\"app.py\"]",
			[]string{"git"},
			"No secrets detected", "--exclude=",
		},
		"format": {
			"[output]\nformat = \"json\"",
			[]string{"git"},
			`"findings"`, "--format=terminal",
		},
		"verbose": {
			"[output]\nverbose = true",
			[]string{"git"},
			"scanning app.py", "--verbose=false",
		},
		"hibp": {
			"[hibp]\nenabled = true",
			[]string{"git"},
			"lookup failed", "--hibp=false",
		},
		"no-color": {
			"[output]\nno_color = true",
			[]string{"config", "show"},
			"No Color:   true", "--no-color=false",
		},
	}

	dir := commitVersions(t, 5)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := filepath.Join(t.TempDir(), "portia.toml")
			require.NoError(t, os.WriteFile(
				config, []byte(tc.config), 0o644,
			))
			args := slices.Concat(tc.command, []string{"--config", config})

			got := portia(t, dir, args...)
			assert.Equal(t, 0, got.code, got.stderr)
			assert.Contains(t, got.stdout+got.stderr, tc.effect)

			args = append(args, tc.flag)
			got = portia(t, dir, args...)
			assert.Equal(t, 0, got.code, got.stderr)
			assert.NotContains(t, got.stdout+got.stderr, tc.effect)
		})
	}
}

func TestNoColorWorksWithAndWithoutAConfig(t *testing.T) {
	detected := color.NoColor
	t.Cleanup(func() { color.NoColor = detected })
	t.Chdir(t.TempDir())
	execute := func(args ...string) error {
		color.NoColor, noColor = false, false
		rootCmd.PersistentFlags().Lookup("no-color").Changed = false
		rootCmd.SetArgs(args)
		return rootCmd.Execute()
	}

	require.NoError(t, os.WriteFile(
		"plain.toml", []byte("[output]\nno_color = true"), 0o644,
	))
	require.NoError(t, execute("config", "show", "--config", "plain.toml"))
	assert.True(t, color.NoColor, "a setting in the config")

	require.Error(t, execute("config", "show", "--no-color", "--config", "."))
	assert.True(t, color.NoColor, "a config that cannot be read")

	require.NoError(t, execute("init", "--no-color"))
	assert.True(t, color.NoColor, "a command that reads no config")
}

func TestExcludeFlagMayEndInAComma(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"app.py": passwordLine, "docs/app.py": passwordLine,
	})
	got := portia(t, dir, "scan", "--exclude", "docs/,", ".")
	assert.Equal(t, 0, got.code)
	assert.Contains(t, got.stdout, "1 secret(s) detected")
}

func TestGitCommandsWorkInASubdirectory(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{"services/api/app.py": passwordLine})
	commitAll(t, dir)
	below := filepath.Join(dir, "services", "api")

	for _, args := range [][]string{
		{"git"}, {"git", "."}, {"git", "--depth", "10", "."},
	} {
		got := portia(t, below, args...)
		assert.Equal(t, 0, got.code, got.stderr)
		assert.Contains(t, got.stdout, "services/api/app.py:1")
	}

	got := portia(t, below, "git", "--staged", ".")
	assert.Equal(t, 0, got.code, got.stderr)
	assert.Contains(t, got.stdout, "No secrets detected")
}

func TestStagedScanInAHookSeesWhatIsCommitted(t *testing.T) {
	t.Parallel()

	self, err := os.Executable()
	require.NoError(t, err)
	hook := fmt.Sprintf(
		"#!/bin/sh\ncd src && %s=1 '%s' git --staged > ../report.txt\n",
		runAsCLI, self,
	)

	for name, commands := range map[string][][]string{
		"git add, git commit": {{"add", "src/app.py"}, {"commit", "-qm", "x"}},
		"git commit --all":    {{"commit", "--all", "-qm", "x"}},
		"git commit <path>":   {{"commit", "-qm", "x", "src/app.py"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeTree(t, map[string]string{
				"src/app.py": "x = 1\n", "src/old.py": passwordLine,
			})
			commitAll(t, dir)
			require.NoError(t, os.WriteFile(
				filepath.Join(dir, ".git", "hooks", "pre-commit"),
				[]byte(hook), 0o755,
			))

			require.NoError(t, os.WriteFile(
				filepath.Join(dir, "src/app.py"), []byte(passwordLine), 0o644,
			))
			for _, args := range commands {
				git(t, dir, 2, args...)
			}

			report, err := os.ReadFile(filepath.Join(dir, "report.txt"))
			require.NoError(t, err)
			assert.Contains(t, string(report), "1 secret(s) detected")
			assert.Contains(t, string(report), "src/app.py:1")
		})
	}
}

func TestScannedTextCannotControlTheTerminal(t *testing.T) {
	t.Parallel()

	const erase, visible = "\x1b[2K", `\x1b[2K`
	const evil = "evil" + erase + ".py"
	dir := writeTree(t, map[string]string{
		evil: passwordLine,
		"app.py": strings.TrimSpace(passwordLine) + " # \r" + erase +
			"No secrets detected\n",
	})
	commitAll(t, dir)
	closed := filepath.Join(dir, "closed"+erase+".py")
	require.NoError(t, os.WriteFile(closed, []byte(passwordLine), 0))

	results := map[string]cliResult{
		"scan":       portia(t, dir, "scan", "--verbose", "."),
		"git":        portia(t, dir, "git", "--verbose", "."),
		"scan error": portia(t, dir, "scan", "--max-size", "8", evil),
	}
	const key = `"\r\u001b[2K" = 1` + "\n"
	for config, args := range map[string][]string{
		`scan = { excludes = ["\r\u001b[2K"] }`:    {"config", "show"},
		`allowlist = { paths = ["[\r\u001b[2K"] }`: {"scan", "."},
		key:       {"scan", "."},
		key + key: {"scan", "."},
	} {
		configured := writeTree(t, map[string]string{".portia.toml": config})
		results[config] = portia(t, configured, args...)
	}

	for name, got := range results {
		output := got.stdout + got.stderr
		assert.Contains(t, output, visible, name)
		assert.NotContains(t, output, erase, name)
		assert.NotContains(t, output, "\r", name)
	}
}

func TestConfigRulesListsEveryIDThatConfigAccepts(t *testing.T) {
	t.Parallel()

	got := portia(t, t.TempDir(), "config", "rules").stdout
	assert.Contains(t, got, "152 detection rules")
	assert.Contains(t, got, "aws-access-key-id")
	assert.Contains(t, got, "high-entropy-string")
}

func TestConfigShowListsRulesAndAllowlist(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{".portia.toml": `
[rules]
enable = ["jwt-token", "generic-password"]
disable = ["jwt-token"]
[allowlist]
paths = ["^docs/"]
values = ["my_test_value"]
stopwords = ["mycompany"]
`})
	got := portia(t, dir, "config", "show").stdout
	for _, want := range []string{
		"[jwt-token generic-password]", "[jwt-token]",
		"[^docs/]", "[my_test_value]", "[mycompany]",
	} {
		assert.Contains(t, got, want)
	}
}

func TestFailedHIBPLookupsAreReported(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{"app.py": passwordLine})
	got := portia(t, dir, "scan", "--hibp", ".")

	assert.Equal(t, 0, got.code)
	assert.Contains(t, got.stdout, "0 checked, 0 breached, 1 failed")
	assert.Contains(t, got.stdout, "lookup failed")
	assert.Contains(t, got.stderr, "connection refused")

	digest := sha1.Sum([]byte("xK9mP2vL5nQ8jR3t"))
	prefix := fmt.Sprintf("%X", digest)[:5]
	assert.NotContains(t, got.stderr, prefix,
		"the hash prefix narrows down the password")
}

func TestEveryReasonForAFailedLookupIsReported(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"app.py":      passwordLine,
		"binary.db":   "\x00password = \"Zk3vQ9xLm2Rt7Yb8\"\n",
		"latin-1.cfg": "password = \"Schl\xfcssel99x!\"\n",
	})
	got := portia(t, dir, "scan", "--hibp", "--format", "json", ".")
	assert.Equal(t, 0, got.code, got.stderr)

	var report struct{ Warnings []string }
	require.NoError(t, json.Unmarshal([]byte(got.stdout), &report))
	want := []string{
		"not scanned: 1 binary file(s)",
		"1 HIBP lookup(s) failed: HIBP lists the hashes of UTF-8 text",
		"2 HIBP lookup(s) failed: HIBP request: proxyconnect",
	}
	require.Len(t, report.Warnings, len(want))
	for i, warning := range report.Warnings {
		assert.True(t, strings.HasPrefix(warning, want[i]), warning)
		assert.Contains(t, got.stderr, warning)
	}
}

func assertJSONDocument(t *testing.T, key string, stdout []byte) {
	t.Helper()
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(stdout, &doc), "%.200q", stdout)
	assert.Contains(t, doc, key)
}
