/*
©AngelaMos | 2026
install_test.go

Tests for install.sh, which run the whole script on a made-up machine

Every fixture is a temporary folder with a home, a cache and a PATH of its own.
curl, docker, id and others are small scripts there, so nothing is downloaded
and no package is installed. BASH_ENV makes HOME read-only, so the installer
stops if it turns to the real home of whoever runs the tests. Only
runInsteadOfInstalling() lifts that, and it leaves out the call of main. Under
nohup, letProgramsReceiveSignals() keeps the installer from ignoring signals.

Tests:
  A release is checked and started once before it replaces an older khaos
  What is missing gets fetched: a clone and a Go to build with, Docker, Compose
  Every shell finds khaos afterwards, or the output says what to add
  After sudo or doas nothing goes into the folders of somebody else
  A failed step or a Ctrl-C leaves nothing half done

Connects to:
  install.sh - the script under test
*/

package khaos

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const (
	keepsHome           = "readonly HOME\n"
	ofSomebodyElse      = "/usr"
	thatFailsForAnother = "100"

	severalOwners = keepsHome + `[() {
    case "$1:${KHAOS_TEST_THEIRS:-}:" in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case "$1:${KHAOS_TEST_SHARED:-}:" in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}
`
	statOfSeveralOwners = `
case ":${KHAOS_TEST_THEIRS:-}:${KHAOS_TEST_SHARED:-}:" in
    *":${!#}:"*) echo "$KHAOS_TEST_OWNER"; exit ;;
esac
PATH=/usr/bin:/bin
exec stat "$@"
`
)

type installerFixture struct {
	root   string
	bin    string
	prefix string
	script string
	env    []string
}

func newInstallerFixture(t *testing.T) installerFixture {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	home := filepath.Join(root, "home")
	for _, path := range []string{bin, home} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"basename", "bash", "cat", "chmod", "cp", "cut", "date", "dirname",
		"du", "env", "grep", "gzip", "head", "install", "ln", "mkdir",
		"mktemp", "mv", "rm", "sed", "sha256sum", "sort", "stat", "tar",
	} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	fixture := installerFixture{
		root: root, bin: bin, prefix: filepath.Join(home, "custom bin"),
		script: script,
		env: []string{
			"PATH=" + bin, "HOME=" + home, "SHELL=/bin/bash", "NO_COLOR=1",
			"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
			"KHAOS_TEST_ROOT=" + root, `KHAOS_TEST_WRITE_OUT=\n`,
			"BASH_ENV=" + filepath.Join(root, "keeps-home"),
		},
	}
	writeFile(t, filepath.Join(root, "keeps-home"), keepsHome)
	fixture.command(t, "id", `case "$1" in
    -un) echo owner ;;
    -u) echo "${KHAOS_TEST_UID:-1000}" ;;
    UNKNOWN) exit 1 ;;
esac
`)
	fixture.command(t, "uname", `case "$1" in
-s) printf '%s\n' "${KHAOS_TEST_SYSTEM:-Linux}" ;;
-m) printf '%s\n' "${KHAOS_TEST_ARCH:-x86_64}" ;;
esac
`)
	fixture.command(t, "curl", `cat >/dev/null
ends_with="$KHAOS_TEST_WRITE_OUT"
while [ "$#" -gt 1 ]; do
    case "$1" in
        -o|--output) exit 23 ;;
        -w) ends_with="$2"; shift ;;
    esac
    shift
done
from_go() { [ "${KHAOS_TEST_GO:-0}" = 1 ] || exit 6; cat "$KHAOS_TEST_ROOT/$1"; }
case "$1" in
    */checksums.txt) cat "$KHAOS_TEST_ROOT/checksums.txt" ;;
    */khaos_linux_amd64.tar.gz)
        [ "${KHAOS_TEST_MISSING_RELEASE:-0}" = 0 ] || exit 22
        cat "$KHAOS_TEST_ROOT/release.tar.gz"
        ;;
    "https://go.dev/VERSION?m=text") from_go go-version ;;
    https://dl.google.com/go/go1.99.0.linux-amd64.tar.gz.sha256) from_go go.sha256 ;;
    https://dl.google.com/go/go1.99.0.linux-amd64.tar.gz) from_go go.tar.gz ;;
    *) exit 22 ;;
esac
printf '%s' "$ends_with"
`)
	fixture.command(
		t, "getent", `[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::$KHAOS_TEST_ROOT/newcomer:/bin/bash"
`,
	)
	fixture.command(
		t,
		"docker",
		`printf '%s\n' "$*" >> "$KHAOS_TEST_ROOT/docker-calls"
case "$*" in
    "compose version") exit 0 ;;
    "info") exit "${KHAOS_TEST_DOCKER_FAILURE:-0}" ;;
    "context inspect"*) printf '%s\n' 'tcp://example.invalid:2376' ;;
    *) exit 99 ;;
esac
`,
	)
	fixture.archive(t, "#!/bin/bash\nprintf 'khaos fixture\n'\n")
	return fixture
}

func (f installerFixture) command(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.bin, name),
		[]byte("#!/bin/bash\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func (f installerFixture) archive(t *testing.T, body string) {
	t.Helper()
	checksum := f.pack(t, "release.tar.gz", "khaos", body)
	writeFile(
		t, filepath.Join(f.root, "checksums.txt"),
		checksum+"  khaos_linux_amd64.tar.gz\n",
	)
}

func (f installerFixture) pack(
	t *testing.T, name, program, body string,
) (checksum string) {
	t.Helper()
	path := filepath.Join(f.root, name)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{
		Name: program, Mode: 0o755, Size: int64(len(body)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	for _, close := range []func() error{
		archive.Close, compressed.Close, file.Close,
	} {
		if err := close(); err != nil {
			t.Fatal(err)
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(contents))
}

func (f installerFixture) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/bash",
		append([]string{f.script}, args...)...)
	cmd.Dir = f.root
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f installerFixture) typed(
	t *testing.T, commands string,
) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(
		t.Context(), "/bin/bash", "-c", commands, "test", f.script,
	)
	cmd.Dir, cmd.Env = f.root, f.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f installerFixture) runWithAStrictUmask(
	t *testing.T, prefix string,
) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(
		t.Context(), "/bin/bash", "-c", `umask 077; exec /bin/bash "$@"`,
		"test", f.script, "--no-docker", "--prefix", prefix,
	)
	cmd.Dir, cmd.Env = f.root, f.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f installerFixture) runInsteadOfInstalling(
	t *testing.T, commands string, args ...string,
) string {
	t.Helper()
	prepares, isCut := strings.CutSuffix(
		readFile(t, f.script), "main </dev/null\n",
	)
	if !isCut {
		t.Fatal("the last line of the installer is not the call of main")
	}
	cmd := exec.CommandContext(
		t.Context(), "/bin/bash", append([]string{"-s", "--"}, args...)...,
	)
	cmd.Dir, cmd.Env = f.root, slices.Concat(f.env, []string{"BASH_ENV="})
	cmd.Stdin = strings.NewReader(prepares + commands)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root owns " + ofSomebodyElse + " and may write anywhere")
	}
}

func letProgramsReceiveSignals(t *testing.T) {
	t.Helper()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(signals) })
}

func (f installerFixture) leaveNoDirectoryToLinkInto(t *testing.T) {
	t.Helper()
	skipAsRoot(t)
	if err := os.Chmod(f.bin, 0o500); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.bin, 0o700) }) //nolint:gosec
}

func (f installerFixture) files(t *testing.T) []string {
	t.Helper()

	var found []string
	if err := filepath.WalkDir(f.root, func(
		path string, _ fs.DirEntry, err error,
	) error {
		found = append(found, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	return found
}

func TestInstallerHelpAndInvalidArgumentsHaveNoSideEffects(t *testing.T) {
	const (
		needsDirectory = "x --prefix needs a directory\n"
		needsRelease   = "x --version needs a release, such as v0.1.0\n"
	)

	for _, each := range []struct {
		args []string
		want string
	}{
		{[]string{"--help"}, "--prefix DIR"},
		{[]string{"--unknown"}, "x unknown option: --unknown (try --help)\n"},
		{[]string{"--prefix"}, needsDirectory},
		{[]string{"--prefix="}, needsDirectory},
		{[]string{"--prefix", ""}, needsDirectory},
		{[]string{"--prefix", "one:two"}, "cannot be on the PATH\n"},
		{[]string{"--version"}, needsRelease},
		{[]string{"--version=not-a-tag"}, needsRelease},
	} {
		t.Run(strings.Join(each.args, " "), func(t *testing.T) {
			fixture := newInstallerFixture(t)
			output, err := fixture.run(t, each.args...)
			if (err == nil) != (each.args[0] == "--help") ||
				!strings.Contains(output, each.want) {
				t.Fatalf("exit = %v, want %q: %s", err, each.want, output)
			}
			if _, err := os.Stat(fixture.prefix); !os.IsNotExist(err) {
				t.Fatal("argument handling changed the install directory")
			}
		})
	}
}

func TestPipedInstallerMakesBareNameWorkInTheParentShell(t *testing.T) {
	fixture := newInstallerFixture(t)
	cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c",
		`set -euo pipefail
cat "$1" | bash -s -- --prefix "$2"
khaos version
cat "$1" | bash -s -- --prefix "$2"
khaos version
`, "test", fixture.script, fixture.prefix)
	cmd.Dir = fixture.root
	cmd.Env = fixture.env
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("piped install: %v\n%s", err, output)
	}
	if strings.Contains(string(output), "\x1b[") {
		t.Fatal("redirected output contains terminal color escapes")
	}
	configuration, err := os.ReadFile(
		filepath.Join(fixture.root, "home", ".profile"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(configuration), "export PATH=") != 1 {
		t.Fatalf("PATH setup was not idempotent: %s", configuration)
	}
	calls, err := os.ReadFile(filepath.Join(fixture.root, "docker-calls"))
	if err != nil || strings.Contains(string(calls), "start") {
		t.Fatalf("running Docker was changed: %s, %v", calls, err)
	}
}

func TestInstallerAddsToTheFilesThatBashReads(t *testing.T) {
	candidates := []string{
		".bashrc", ".bash_profile", ".bash_login", ".profile",
	}

	for name, each := range map[string]struct {
		has   []string
		holds string
		login string
	}{
		"all of them":           {candidates, "# mine\n", ".bash_profile"},
		"no .bashrc":            {candidates[1:], "# mine\n", ".bash_profile"},
		"a .bash_login":         {candidates[2:], "# mine\n", ".bash_login"},
		"only a .profile":       {candidates[3:], "# mine\n", ".profile"},
		"none, as on a new box": {nil, "", ".profile"},
		"one reads the other":   {candidates[1:], ". ~/.bashrc\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			home := filepath.Join(fixture.root, "home")
			for _, file := range each.has {
				if err := os.WriteFile(
					filepath.Join(home, file), []byte(each.holds), 0o600,
				); err != nil {
					t.Fatal(err)
				}
			}

			output, err := fixture.run(t, "--prefix", fixture.prefix)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}

			for _, file := range candidates {
				wanted := file == ".bashrc" || file == each.login
				contents, err := os.ReadFile(filepath.Join(home, file))
				if wired := strings.Contains(
					string(contents), "export PATH=",
				); wired != wanted {
					t.Errorf("%s holds the PATH: %v", file, wired)
				}
				if err == nil && !wanted && !slices.Contains(each.has, file) {
					t.Errorf("%s was created", file)
				}
			}
		})
	}
}

func TestInstallerTakesADirectoryHoweverItIsNamed(t *testing.T) {
	for directory, folder := range map[string]string{
		"~/tools": "home/tools", "~": "home", "tools": "tools",
		"my tools": "my tools",
	} {
		for name, given := range map[string]struct{ args, env []string }{
			"beside its flag":    {args: []string{"--prefix", directory}},
			"joined to its flag": {args: []string{"--prefix=" + directory}},
			"in the environment": {
				env: []string{"KHAOS_INSTALL_DIR=" + directory},
			},
		} {
			t.Run(directory+" "+name, func(t *testing.T) {
				fixture := newInstallerFixture(t)
				fixture.env = append(fixture.env, given.env...)

				output, err := fixture.run(
					t, append([]string{"--no-docker"}, given.args...)...,
				)
				if err != nil {
					t.Fatalf("%v\n%s", err, output)
				}
				wanted := filepath.Join(fixture.root, folder)
				if _, err := os.Stat(
					filepath.Join(wanted, "khaos"),
				); err != nil {
					t.Error(err)
				}
				profile := filepath.Join(fixture.root, "home", ".profile")
				line := `export PATH="` + wanted + `:$PATH"`
				if text := readFile(t, profile); !strings.Contains(text, line) {
					t.Errorf("a login reads %q", text)
				}
			})
		}
	}
}

func TestInstallerKnowsADirectoryHoweverItIsSpelled(t *testing.T) {
	for name, prefix := range map[string]string{
		"with a slash at the end":     "/tools/bin/",
		"on PATH, with a slash there": "/bin/",
		"on PATH, the long way round": "/home/../bin",
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			for _, args := range [][]string{
				{"--prefix", fixture.root + prefix},
				{"--prefix=" + fixture.root + prefix},
			} {
				output, err := fixture.run(t, args...)
				if err != nil {
					t.Fatalf("%q: %v\n%s", args, err, output)
				}
			}

			installed := filepath.Join(fixture.root, prefix, "khaos")
			if info, err := os.Lstat(installed); err != nil ||
				!info.Mode().IsRegular() {
				t.Fatalf("%s is not the program (%v)", installed, err)
			}
		})
	}
}

func TestInstallerKeepsAPackageManagerOffItsOutput(t *testing.T) {
	for _, becomesRoot := range []string{"sudo", "doas"} {
		t.Run(becomesRoot, func(t *testing.T) {
			installsWithAPackageManager(t, becomesRoot)
		})
	}
}

func installsWithAPackageManager(t *testing.T, becomesRoot string) {
	t.Helper()
	fixture := newInstallerFixture(t)
	tar := filepath.Join(fixture.bin, "tar")
	real, err := os.Readlink(tar)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(tar); err != nil {
		t.Fatal(err)
	}
	fixture.command(t, becomesRoot, `[ "$1" != -v ] || exit 1
BY_ROOT=yes "$@"
`)
	fixture.command(t, "apt-get", `[ "${BY_ROOT:-}" = yes ] || exit 77
echo "Reading package lists"
if [ "$1" = update ]; then echo "one source has no signature" >&2; exit 100; fi
if [ "$1" = install ]; then ln -s "`+real+`" "`+tar+`"; fi
`)

	install := exec.CommandContext(
		t.Context(), "/bin/bash", fixture.script, "--prefix", fixture.prefix,
	)
	install.Dir, install.Env = fixture.root, fixture.env
	var stdout, stderr strings.Builder
	install.Stdout, install.Stderr = &stdout, &stderr
	if err := install.Run(); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	if stdout.String() != "" ||
		!strings.Contains(stderr.String(), "Reading package lists") {
		t.Fatalf("stdout: %q\nstderr: %s", stdout.String(), stderr.String())
	}
}

func TestInstallerThatStopsSaysSoAndLeavesNothing(t *testing.T) {
	const cause = "x cannot reach go.dev to download Go"

	fixture := newInstallerFixture(t)
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	fixture.env = append(
		fixture.env, "KHAOS_SOURCE_DIR="+source, "KHAOS_TEST_MISSING_RELEASE=1",
	)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err == nil {
		t.Fatalf("an installation without a program succeeded:\n%s", output)
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if last := lines[len(lines)-1]; !strings.Contains(
		last, "install failed",
	) {
		t.Errorf("the last words are %q", last)
	}
	if !strings.Contains(output, cause) {
		t.Errorf("the cause is missing:\n%s", output)
	}
	cache := filepath.Join(fixture.root, "cache")
	if left, err := os.ReadDir(cache); err != nil || len(left) != 0 {
		t.Errorf("%v is left behind (%v)", left, err)
	}
}

func TestInstallerRejectsBadChecksumBeforeReplacingExistingBinary(
	t *testing.T,
) {
	fixture := newInstallerFixture(t)
	if err := os.MkdirAll(fixture.prefix, 0o700); err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(fixture.prefix, "khaos")
	if err := os.WriteFile(installed, []byte("original"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(fixture.root, "checksums.txt"),
		[]byte(
			strings.Repeat("0", 64)+"  khaos_linux_amd64.tar.gz\n",
		),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	output, err := fixture.run(t, "--prefix", fixture.prefix)
	if err == nil || !strings.Contains(
		output, "khaos_linux_amd64.tar.gz does not match its checksum",
	) {
		t.Fatalf("corrupt release accepted: %v\n%s", err, output)
	}
	contents, err := os.ReadFile(installed)
	if err != nil || string(contents) != "original" {
		t.Fatal("checksum failure replaced the existing installation")
	}
}

func TestMissingReleaseBuildsStaticSource(t *testing.T) {
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	for name, cache := range map[string][]string{
		"in the usual cache":   nil,
		"in a relative folder": {"XDG_CACHE_HOME=my cache"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(
				fixture.env, "KHAOS_TEST_MISSING_RELEASE=1",
				"KHAOS_SOURCE_DIR="+source,
			)
			fixture.env = append(fixture.env, cache...)
			fixture.command(
				t,
				"go",
				`if [ "$1" = env ]; then printf 'go1.26.5\n'; exit; fi
[ "$1" = build ] && [ "$CGO_ENABLED" = 0 ] || exit 81
case "$XDG_CACHE_HOME" in /*) ;; *) echo "caches in $XDG_CACHE_HOME" >&2; exit 83 ;; esac
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then destination="$2"; break; fi
    shift
done
case "$destination" in "$XDG_CACHE_HOME"/*) ;; *) echo "builds in $destination" >&2; exit 82 ;; esac
case "$TMPDIR" in "$XDG_CACHE_HOME"/*) ;; *) echo "TMPDIR is $TMPDIR" >&2; exit 84 ;; esac
printf '#!/bin/bash\nprintf "khaos source-fixture\\n"\n' > "$destination"
chmod 0755 "$destination"
`,
			)
			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			if err != nil || !strings.Contains(output, "khaos source-fixture") {
				t.Fatalf("source fallback failed: %v\n%s", err, output)
			}
		})
	}
}

const gitThatClones = `[ "$1" = clone ] || exit 0
for destination; do :; done
[ ! -e "$destination" ] || exit 128
case " $* " in *" core.autocrlf=false "*) end= ;; *) end=$'\r' ;; esac
mkdir -p "$destination/cmd/khaos"
printf 'module github.com/CarterPerez-dev/khaos%s\n' "$end" > "$destination/go.mod"
: > "$destination/cmd/khaos/main.go"
`

func newFixtureThatClones(t *testing.T) (installerFixture, string) {
	t.Helper()
	fixture := newInstallerFixture(t)
	fixture.env = append(fixture.env, "KHAOS_TEST_MISSING_RELEASE=1")
	fixture.command(t, "git", gitThatClones)
	fixture.command(t, "go", `if [ "$1" = env ]; then echo go1.26.5; exit; fi
[ -f cmd/khaos/main.go ]
while [ "$1" != -o ]; do shift; done
printf '#!/bin/bash\necho khaos from the clone\n' > "$2"
chmod 0755 "$2"
`)
	return fixture, filepath.Join(fixture.root, "cache", "khaos-src")
}

func (f installerFixture) pipe(
	t *testing.T, args ...string,
) (string, error) {
	t.Helper()
	script, err := os.Open(f.script)
	if err != nil {
		t.Fatal(err)
	}
	defer script.Close()
	install := exec.CommandContext(
		t.Context(), "/bin/bash", append([]string{
			"-s", "--", "--no-docker", "--prefix", f.prefix,
		}, args...)...,
	)
	install.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	install.Dir, install.Env, install.Stdin = f.root, f.env, script
	output, err := install.CombinedOutput()
	return string(output), err
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestInstallerReplacesACloneThatWasInterrupted(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)
	for _, left := range []string{clone, clone + ".part"} {
		if err := os.MkdirAll(filepath.Join(left, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	output, err := fixture.pipe(t)
	if err != nil || !strings.Contains(output, "khaos from the clone") {
		t.Fatalf("%v\n%s", err, output)
	}
}

func TestInstallerUpdatesTheCloneItHas(t *testing.T) {
	const logsAndPulls = `echo "$*" >> "$KHAOS_TEST_ROOT/git-calls"
[ "${3:-}" != pull ] || exit "$KHAOS_TEST_PULL"
`

	for pull, isUpdated := range map[string]bool{"0": true, "1": false} {
		t.Run("exit "+pull, func(t *testing.T) {
			fixture, clone := newFixtureThatClones(t)
			fixture.command(t, "git", logsAndPulls+gitThatClones)
			fixture.env = append(fixture.env, "KHAOS_TEST_PULL="+pull)

			if output, err := fixture.pipe(t); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			output, err := fixture.pipe(t)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}

			calls := readFile(t, filepath.Join(fixture.root, "git-calls"))
			update := "-C " + clone + " pull --ff-only --quiet\n"
			if strings.Count(calls, "clone ") != 1 ||
				strings.Count(calls, update) != 1 {
				t.Errorf("git got %q", calls)
			}
			const old = "! pull failed; using existing clone\n"
			if strings.Contains(output, old) == isUpdated {
				t.Errorf("the clone is up to date: %v\n%s", isUpdated, output)
			}
		})
	}
}

func TestInstallerRefusesARepositoryWithoutKhaos(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)
	fixture.command(t, "git", "mkdir -p \"${!#}/.git\"\n")

	output, err := fixture.pipe(t)

	want := "  x https://github.com/CarterPerez-dev/khaos.git has no module " +
		"github.com/CarterPerez-dev/khaos\nx install failed\n"
	if err == nil || !strings.HasSuffix(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
	if _, err := os.Stat(clone); err == nil {
		t.Error("the repository is kept")
	}
}

func TestInstallerKeepsACloneInWhichSomebodyWorked(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)
	writeFile(t, filepath.Join(clone, "go.mod"), "module example.org/mine\n")

	output, err := fixture.pipe(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	kept, err := filepath.Glob(clone + ".*")
	if err != nil || len(kept) != 1 {
		t.Fatalf("%v is kept (%v)", kept, err)
	}
	if text := readFile(t, filepath.Join(kept[0], "go.mod")); text !=
		"module example.org/mine\n" {
		t.Errorf("the clone that was kept says %q", text)
	}
	if want := "It is kept as " + kept[0]; !strings.Contains(output, want) {
		t.Errorf("the output does not say %q:\n%s", want, output)
	}
}

func TestInstallerLeavesACloneInItsPlaceWithoutANewOne(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)
	writeFile(t, filepath.Join(clone, "notes"), "mine")
	fixture.command(t, "git", "exit 128\n")

	output, err := fixture.pipe(t)

	want := "  x clone failed from https://github.com/CarterPerez-dev/" +
		"khaos.git\nx install failed\n"
	if err == nil || !strings.HasSuffix(output, want) {
		t.Fatalf("%v, want %q:\n%s", err, want, output)
	}
	if text := readFile(t, filepath.Join(clone, "notes")); text != "mine" {
		t.Errorf("the notes say %q", text)
	}
}

func TestInstallerClonesTheLineEndsOfTheRepository(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)

	if output, err := fixture.pipe(t); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	module := filepath.Join(clone, "go.mod")
	if text := readFile(t, module); strings.Contains(text, "\r") {
		t.Errorf("go.mod says %q", text)
	}

	writeFile(t, module, "module github.com/CarterPerez-dev/khaos\r\n")
	fixture.command(t, "git", "[ \"$1\" != clone ]\n")
	if output, err := fixture.pipe(t); err != nil {
		t.Errorf(
			"a clone of an earlier installer is not used: %v\n%s",
			err,
			output,
		)
	}
}

func goStub(version string) string {
	return "version=" + version + `
case "${GOROOT:-}${GOTOOLCHAIN:-}${GO111MODULE:-}${GOWORK:-}" in *broken*) exit 2 ;; esac
case "${GOEXPERIMENT:-}${GOTMPDIR:-}${GOAMD64:-}${GOARM64:-}" in *broken*) exit 2 ;; esac
case "$1 $2" in
    "env GOVERSION") echo "go$version"; exit ;;
    "env "*) echo "$2"; exit ;;
esac
echo "go$version in $PWD: $*" >> "$KHAOS_TEST_ROOT/go-calls"
case " ${KHAOS_TEST_CANNOT_BUILD:-} " in *" $version "*) exit 1 ;; esac
module="${GOMODCACHE:-${GOPATH:-$HOME/go}/pkg/mod}/dependency"
mkdir -p "$module" "${XDG_CONFIG_HOME:-$HOME/.config}/go"
: > "$module/code.go"
[ -z "${GOPATH:-}" ] || [ "${GOFLAGS:-}" = -modcacherw ] || chmod 500 "$module"
while [ "$1" != -o ]; do shift; done
printf '#!/bin/bash\necho "khaos built by go%s"\n' "$version" > "$2"
chmod 0755 "$2"
`
}

func (f installerFixture) offersGo(t *testing.T) {
	t.Helper()
	checksum := f.pack(
		t, "go.tar.gz", "go/bin/go",
		"#!/bin/bash\nset -eu\n"+goStub("1.99.0"),
	)
	writeFile(t, filepath.Join(f.root, "go.sha256"), checksum)
	writeFile(t, filepath.Join(f.root, "go-version"), "go1.99.0\ntime 2026\n")
}

func TestInstallerBringsGoForTheBuildOnly(t *testing.T) {
	for name, each := range map[string]struct {
		installed   string
		cannotBuild string
	}{
		"when it is missing":     {"", ""},
		"when it is too old":     {"1.20.14", ""},
		"when it cannot build":   {"1.26.5", "1.26.5"},
		"when it does not start": {"broken", ""},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, clone := newFixtureThatClones(t)
			fixture.offersGo(t)
			if err := os.Remove(filepath.Join(fixture.bin, "go")); err != nil {
				t.Fatal(err)
			}
			home := filepath.Join(fixture.root, "home")
			fixture.env = append(
				fixture.env, "KHAOS_TEST_GO=1",
				"KHAOS_TEST_CANNOT_BUILD="+each.cannotBuild,
				"GOMODCACHE="+filepath.Join(home, "modules"),
			)
			switch each.installed {
			case "":
			case "broken":
				fixture.command(t, "go", "exit 126\n")
			default:
				fixture.command(t, "go", goStub(each.installed))
			}

			output, err := fixture.pipe(t)
			if err != nil ||
				!strings.Contains(output, "khaos built by go1.99.0") {
				t.Fatalf("%v\n%s", err, output)
			}
			if strings.Contains(output, "dev commands") {
				t.Error("the recipes need the Go that is deleted")
			}
			if left, err := os.ReadDir(filepath.Dir(clone)); err != nil ||
				len(left) != 1 {
				t.Errorf("%v is left in the cache (%v)", left, err)
			}
			for _, name := range []string{"go", "modules", ".config"} {
				if _, err := os.Stat(
					filepath.Join(home, name),
				); err == nil {
					t.Errorf("there is a %s in the home", name)
				}
			}
		})
	}
}

func TestInstallerGivesUpWhenNoGoCanBuild(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	fixture.offersGo(t)
	fixture.command(t, "go", goStub("1.26.5"))
	fixture.env = append(
		fixture.env, "KHAOS_TEST_GO=1",
		"KHAOS_TEST_CANNOT_BUILD=1.26.5 1.99.0",
	)

	output, err := fixture.pipe(t)

	for _, want := range []string{
		"! the build with your Go failed; trying again with one for this build only\n",
		"  x the build failed\nx install failed\n",
	} {
		if err == nil || !strings.Contains(output, want) {
			t.Errorf("%v, the output does not say %q:\n%s", err, want, output)
		}
	}
	if _, err := os.Stat(fixture.prefix); err == nil {
		t.Error("there is a folder for a khaos that was not built")
	}
}

func TestInstallerRefusesAGoThatWasDamagedOnTheWay(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	fixture.offersGo(t)
	writeFile(
		t, filepath.Join(fixture.root, "go.sha256"), strings.Repeat("0", 64),
	)
	if err := os.Remove(filepath.Join(fixture.bin, "go")); err != nil {
		t.Fatal(err)
	}
	fixture.env = append(fixture.env, "KHAOS_TEST_GO=1")

	output, err := fixture.pipe(t)

	want := "go1.99.0.linux-amd64.tar.gz does not match its checksum"
	if err == nil || !strings.Contains(output, want) {
		t.Errorf("%v\n%s", err, output)
	}
	if _, err := os.Stat(
		filepath.Join(fixture.root, "go-calls"),
	); err == nil {
		t.Error("the damaged Go was started")
	}
}

func TestInstallerBuildsDespiteTheGoSettingsOfTheUser(t *testing.T) {
	for _, setting := range []string{
		"GOROOT", "GOTOOLCHAIN", "GO111MODULE", "GOWORK", "GOEXPERIMENT",
		"GOTMPDIR", "GOAMD64", "GOARM64",
	} {
		t.Run(setting, func(t *testing.T) {
			fixture, _ := newFixtureThatClones(t)
			fixture.command(t, "go", goStub("1.26.5"))
			fixture.env = append(fixture.env, setting+"=broken")

			output, err := fixture.pipe(t)
			if err != nil ||
				!strings.Contains(output, "khaos built by go1.26.5") {
				t.Errorf("%v\n%s", err, output)
			}
		})
	}
}

func TestInstallerRecordsTheCommitWhereGitAnswers(t *testing.T) {
	const answers = "case \"$1\" in rev-parse) exit \"$KHAOS_TEST_GIT\" ;; esac\n"

	for git, want := range map[string]string{
		"0":   " build -buildvcs=auto ",
		"128": " build -buildvcs=false ",
	} {
		t.Run("exit "+git, func(t *testing.T) {
			fixture, _ := newFixtureThatClones(t)
			fixture.command(t, "git", answers+gitThatClones)
			fixture.command(t, "go", goStub("1.26.5"))
			fixture.env = append(fixture.env, "KHAOS_TEST_GIT="+git)

			if output, err := fixture.pipe(t); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			calls := readFile(t, filepath.Join(fixture.root, "go-calls"))
			if !strings.Contains(calls, want) {
				t.Errorf("go got %q", calls)
			}
		})
	}
}

func TestInstallerClonesTheVersionThatWasAskedFor(t *testing.T) {
	const fork = "https://example.org/fork.git"

	for name, each := range map[string]struct {
		env, args []string
		want      string
	}{
		"a release": {
			nil,
			[]string{"--version", "v1.2.3"},
			" --branch v1.2.3 --quiet https://github.com/CarterPerez-dev/khaos.git ",
		},
		"a branch": {
			[]string{"KHAOS_REF=feature/next"},
			nil,
			" --branch feature/next --quiet https://github.com/CarterPerez-dev/khaos.git ",
		},
		"a fork": {
			[]string{"KHAOS_REPO_URL=" + fork},
			nil,
			" --branch main --quiet " + fork + " ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, clone := newFixtureThatClones(t)
			fixture.command(
				t, "git",
				`echo "$*" >> "$KHAOS_TEST_ROOT/git-calls"`+"\n"+gitThatClones,
			)
			fixture.env = append(fixture.env, each.env...)
			writeFile(
				t, filepath.Join(clone, "go.mod"),
				"module github.com/CarterPerez-dev/khaos\n",
			)

			output, err := fixture.run(
				t, append(
					[]string{"--no-docker", "--source"}, each.args...,
				)...,
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			calls := readFile(t, filepath.Join(fixture.root, "git-calls"))
			if !strings.Contains(calls, each.want) {
				t.Errorf("git got %q", calls)
			}
			if left, err := os.ReadDir(filepath.Dir(clone)); err != nil ||
				len(left) != 1 {
				t.Errorf("%v is left in the cache (%v)", left, err)
			}
		})
	}
}

func (f installerFixture) movesIntoAPackage(t *testing.T, tool string) {
	t.Helper()
	f.command(t, "sudo", "exec \"$@\"\n")
	f.command(t, "apt-get", `[ "$1" = install ] || exit 0
for name; do
    if [ -e "$KHAOS_TEST_ROOT/packages/$name" ]; then
        cp -P "$KHAOS_TEST_ROOT/packages/$name" "$KHAOS_TEST_ROOT/bin/$name"
    fi
done
if [ "${KHAOS_TEST_CTRL_C:-0}" = 1 ]; then trap '' INT; kill -INT 0; fi
exit "${KHAOS_TEST_APT:-0}"
`)
	packages := filepath.Join(f.root, "packages")
	if err := os.Mkdir(packages, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(
		filepath.Join(f.bin, tool), filepath.Join(packages, tool),
	); err != nil {
		t.Fatal(err)
	}
}

func TestInstallerTakesAReleaseWithToolsFromAPackage(t *testing.T) {
	for _, tool := range []string{"curl", "tar", "gzip"} {
		t.Run(tool, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.movesIntoAPackage(t, tool)
			fixture.env = append(
				fixture.env, "KHAOS_TEST_APT="+thatFailsForAnother,
			)

			output, err := fixture.pipe(t)

			if err != nil || !strings.Contains(output, "khaos fixture") ||
				strings.Contains(output, "will build from source") {
				t.Errorf("%v\n%s", err, output)
			}
		})
	}
}

func TestInstallerGetsWhatItLacksFromAPackage(t *testing.T) {
	for _, tool := range []string{"git", "curl", "tar", "gzip"} {
		for _, status := range []string{"0", thatFailsForAnother} {
			for _, option := range []string{"--no-docker", "--source"} {
				t.Run(tool+" "+status+" "+option, func(t *testing.T) {
					fixture, _ := newFixtureThatClones(t)
					fixture.offersGo(t)
					fixture.movesIntoAPackage(t, tool)
					if err := os.Remove(
						filepath.Join(fixture.bin, "go"),
					); err != nil {
						t.Fatal(err)
					}
					fixture.env = append(
						fixture.env, "KHAOS_TEST_GO=1",
						"KHAOS_TEST_APT="+status,
					)

					output, err := fixture.pipe(t, option)
					if err != nil ||
						!strings.Contains(output, "khaos built by go1.99.0") {
						t.Errorf("%v\n%s", err, output)
					}
				})
			}
		}
	}
}

func TestInstallerSaysThatItCannotGetGit(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	fixture.movesIntoAPackage(t, "git")
	if err := os.Remove(
		filepath.Join(fixture.root, "packages", "git"),
	); err != nil {
		t.Fatal(err)
	}

	output, err := fixture.pipe(t)

	want := "  x could not install git; install it then re-run\n" +
		"x install failed\n"
	if err == nil || !strings.HasSuffix(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
}

func TestInstallerStopsWhenThePackageManagerTakesTheCtrlC(t *testing.T) {
	const interrupted = 130
	letProgramsReceiveSignals(t)

	for name, each := range map[string]struct{ tool, setting, next string }{
		"before the usual clone": {"git", "KHAOS_REF=", "cloning"},
		"before one of a branch": {"git", "KHAOS_REF=next", "cloning"},
		"before it brings a go":  {"tar", "KHAOS_TEST_GO=1", "downloading go"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, clone := newFixtureThatClones(t)
			fixture.offersGo(t)
			fixture.command(t, "go", goStub("1.20.14"))
			fixture.movesIntoAPackage(t, each.tool)
			fixture.env = append(
				fixture.env, "KHAOS_TEST_CTRL_C=1", each.setting,
			)

			output, err := fixture.pipe(t)

			var stopped *exec.ExitError
			if !errors.As(err, &stopped) || stopped.ExitCode() != interrupted {
				t.Errorf("%v\n%s", err, output)
			}
			if strings.Contains(output, each.next) {
				t.Errorf("it went on:\n%s", output)
			}
			unfinished := filepath.Join(filepath.Dir(clone), "khaos-*.*")
			if left, err := filepath.Glob(unfinished); err != nil ||
				len(left) != 0 {
				t.Errorf("%v is left behind (%v)", left, err)
			}
		})
	}
}

func TestInstallerUnpacksAReleaseOnlyWithTheToolsForIt(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	fixture.env = append(fixture.env, "KHAOS_TEST_MISSING_RELEASE=0")
	fixture.command(t, "go", goStub("1.26.5"))
	if err := os.Remove(filepath.Join(fixture.bin, "tar")); err != nil {
		t.Fatal(err)
	}

	output, err := fixture.pipe(t)

	want := "no tar or gzip to unpack the release; will build from source"
	if err != nil || !strings.Contains(output, want) ||
		!strings.Contains(output, "khaos built by go1.26.5") {
		t.Errorf("%v\n%s", err, output)
	}
}

func homeOfWhoeverRunsThis(t *testing.T) string {
	t.Helper()
	answer, err := exec.CommandContext(
		t.Context(), "/bin/bash", "-c", "unset HOME; echo ~",
	).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(answer))
}

func TestInstallerFindsTheHomeWhereNothingNamesIt(t *testing.T) {
	const showFolders = `
echo "$CACHE_DIR"
echo "$INSTALL_DIR"
env | grep ^HOME=
`
	home := homeOfWhoeverRunsThis(t)

	for name, isHome := range map[string]func(string) bool{
		"not set": func(setting string) bool {
			return strings.HasPrefix(setting, "HOME=")
		},
		"empty": func(string) bool { return false },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = slices.DeleteFunc(
				append(fixture.env, "HOME=", "XDG_CACHE_HOME="), isHome,
			)

			output := fixture.runInsteadOfInstalling(t, showFolders)

			want := home + "/.cache\n" + home + "/.local/bin\nHOME=" + home +
				"\n"
			if output != want {
				t.Errorf("%q, want %q", output, want)
			}
		})
	}
}

func (f installerFixture) leaveToSomebodyElse(
	t *testing.T, owner string, folders ...string,
) {
	t.Helper()
	for _, folder := range folders {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(f.bin, "stat")); err != nil {
		t.Fatal(err)
	}
	f.command(t, "stat", statOfSeveralOwners)
	writeFile(t, filepath.Join(f.root, "keeps-home"), fmt.Sprintf(
		"export KHAOS_TEST_OWNER='%s' KHAOS_TEST_THEIRS='%s'\n%s",
		owner, strings.Join(folders, ":"), severalOwners,
	))
}

func TestInstallerSaysWhichFoldersOfTheHomeItNeedsBack(t *testing.T) {
	for name, each := range map[string]struct {
		owner, whose, asRoot string
		theirs, needed       []string
	}{
		"one for khaos": {
			"root", "root", "sudo",
			[]string{".local/my tools"},
			[]string{".local/my tools"},
		},
		"one for the build": {
			"root", "root", "sudo", []string{".cache"}, []string{".cache"},
		},
		"one that khaos uses itself": {
			"root", "root", "sudo",
			[]string{".cache/khaos"},
			[]string{".cache/khaos"},
		},
		"two in one line": {
			"root", "root", "doas",
			[]string{".cache/khaos-src", ".local"},
			[]string{".local", ".cache/khaos-src"},
		},
		"one with others in it": {
			"root", "root", "sudo",
			[]string{".local", ".local/my tools", ".cache", ".cache/khaos"},
			[]string{".local", ".cache"},
		},
		"one inside of the clone, where git writes": {
			"root", "somebody else", "sudo",
			[]string{".cache/khaos-src/.git/objects/.theirs"},
			[]string{".cache/khaos-src"},
		},
		"one of somebody without a name": {
			"UNKNOWN", "somebody else", "sudo",
			[]string{".local"},
			[]string{".local"},
		},
		"one that nobody here can give back": {
			"root", "root", "as root:", []string{".local"}, []string{".local"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, _ := newFixtureThatClones(t)
			fixture.env = append(fixture.env, "XDG_CACHE_HOME=")
			home := filepath.Join(fixture.root, "home")
			fixture.prefix = filepath.Join(home, ".local/my tools/bin")
			fixture.command(t, "chown", "printf '%s\\n' \"$@\"\n")
			if each.asRoot != "as root:" {
				fixture.command(t, each.asRoot, "exec \"$@\"\n")
			}
			var theirs []string
			for _, folder := range each.theirs {
				theirs = append(theirs, filepath.Join(home, folder))
			}
			fixture.leaveToSomebodyElse(t, each.owner, theirs...)

			output, err := fixture.pipe(t)

			said := "  x parts of your home belong to " + each.whose +
				". Run this installer again after:  " + each.asRoot + " "
			_, command, isSaid := strings.Cut(output, said)
			if err == nil || !isSaid ||
				strings.Contains(output, "looking for a release") {
				t.Fatalf("%v, want %q:\n%s", err, said, output)
			}
			command, _, _ = strings.Cut(command, "\n")
			given, err := fixture.typed(t, command)
			want := "-R\nowner\n"
			for _, folder := range each.needed {
				want += filepath.Join(home, folder) + "\n"
			}
			if err != nil || given != want {
				t.Errorf("%s gives back %q (%v)", command, given, err)
			}
		})
	}
}

func TestInstallerGivesFoldersBackToAUserWithoutAName(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	theirs := filepath.Join(fixture.root, "home/.local")
	fixture.prefix = filepath.Join(theirs, "bin")
	fixture.leaveToSomebodyElse(t, "root", theirs)
	fixture.command(t, "id", "echo 4321; [ \"$1\" != -un ]\n")

	output, err := fixture.pipe(t)

	want := " chown -R 4321 " + theirs + "\nx install failed\n"
	if err == nil || !strings.HasSuffix(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
}

func TestInstallerIsNotStoppedByFoldersThatItCanDoWithout(t *testing.T) {
	const (
		fromACheckout = `bash "$1"`
		fromAPipe     = `bash < "$1"`
	)

	for name, each := range map[string]struct {
		folder, command string
		isShared        bool
	}{
		"its own clone, started in a checkout": {
			".cache/khaos-src", fromACheckout, false,
		},
		"its own clone, for a branch that was asked for": {
			".cache/khaos-src", "KHAOS_REF=next " + fromAPipe, false,
		},
		"what the containers of root leave in the clone": {
			".cache/khaos-src/range/tmp", fromAPipe, false,
		},
		"a neighbor in the cache": {".cache/other", fromAPipe, false},
		"one that others share":   {".cache", fromAPipe, true},
		"a link, which chown would not follow": {
			".local", fromAPipe, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, _ := newFixtureThatClones(t)
			fixture.env = append(fixture.env, "XDG_CACHE_HOME=")
			home := filepath.Join(fixture.root, "home")
			clone := filepath.Join(home, ".cache/khaos-src")
			writeFile(
				t, filepath.Join(clone, "go.mod"),
				"module github.com/CarterPerez-dev/khaos\n",
			)
			writeFile(t, filepath.Join(clone, "cmd/khaos/main.go"), "")
			readOnly := filepath.Join(clone, ".git/read-only")
			writeFile(t, readOnly, "")
			if err := os.Chmod(readOnly, 0o400); err != nil {
				t.Fatal(err)
			}
			for link, folder := range map[string]string{
				filepath.Join(clone, ".git/link"): ofSomebodyElse,
				filepath.Join(home, ".local"):     t.TempDir(),
			} {
				if err := os.Symlink(folder, link); err != nil {
					t.Fatal(err)
				}
			}
			folder := filepath.Join(home, each.folder)
			if each.isShared {
				fixture.leaveToSomebodyElse(t, "root")
				fixture.env = append(fixture.env, "KHAOS_TEST_SHARED="+folder)
			} else {
				fixture.leaveToSomebodyElse(t, "root", folder)
			}

			output, err := fixture.typed(t, each.command)

			if err != nil || !strings.Contains(output, "khaos is ready.") {
				t.Errorf("%v\n%s", err, output)
			}
		})
	}
}

func TestInstallerBuildsTheCheckoutItIsIn(t *testing.T) {
	for name, command := range map[string]string{
		"started from outside": "bash checkout/install.sh",
		"piped into bash":      "cd checkout; bash < install.sh",
		"started as a copy": "cp checkout/install.sh .; cd checkout\n" +
			`bash "$OLDPWD/install.sh"`,
	} {
		t.Run(name, func(t *testing.T) {
			fixture, clone := newFixtureThatClones(t)
			fixture.command(t, "go", goStub("1.26.5"))
			fixture.env = append(fixture.env, "CDPATH=.")
			checkout := filepath.Join(fixture.root, "checkout")
			if err := os.Symlink(
				filepath.Dir(fixture.script), checkout,
			); err != nil {
				t.Fatal(err)
			}

			output, err := fixture.typed(t, command)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}

			calls := readFile(t, filepath.Join(fixture.root, "go-calls"))
			if !strings.Contains(calls, "in "+checkout+": build ") {
				t.Errorf("go got %q", calls)
			}
			if _, err := os.Stat(clone); err == nil {
				t.Error("there is a clone that nobody needs")
			}
		})
	}
}

func TestInstallerClonesWhereItCannotOpenTheCheckoutItIsIn(t *testing.T) {
	skipAsRoot(t)
	fixture, clone := newFixtureThatClones(t)
	fixture.command(t, "git", "[ -d \"$PWD\" ] || exit 128\n"+gitThatClones)
	fixture.command(t, "go", goStub("1.26.5"))

	output, err := fixture.typed(t, `mkdir -p private/checkout
cd private/checkout
cp "$1" "${1%/*}/go.mod" .
chmod 0 ..; bash ./install.sh; status=$?
chmod 700 ..; exit $status`)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	calls := readFile(t, filepath.Join(fixture.root, "go-calls"))
	if !strings.Contains(calls, "in "+clone+": build ") {
		t.Errorf("go got %q", calls)
	}
}

func TestInstallerNamesACopyThatTheCallerKeepsAfterSudo(t *testing.T) {
	const sudo = "SUDO_USER=newcomer"

	for name, each := range map[string]struct {
		env, prefix string
		isNamed     bool
	}{
		"for everybody":         {sudo + " KHAOS_TEST_UID=0", "tools", true},
		"for root only":         {sudo + " KHAOS_TEST_UID=0", "home/tools", false},
		"by another user":       {sudo, "tools", false},
		"by root, without sudo": {"KHAOS_TEST_UID=0", "tools", false},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, strings.Fields(each.env)...)
			older := filepath.Join(fixture.root, "newcomer/.local/bin/khaos")
			writeFile(t, older, "")
			if err := os.Chmod(older, 0o700); err != nil { //nolint:gosec
				t.Fatal(err)
			}

			output, err := fixture.run(
				t, "--no-docker", "--prefix",
				filepath.Join(fixture.root, each.prefix),
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			hint := "if your terminal still runs " + older + ", delete that file"
			if named := strings.Contains(output, hint); named != each.isNamed {
				t.Errorf("the copy is named: %v\n%s", named, output)
			}
		})
	}
}

func TestInstallerAsRootKeepsAFolderOfSomebodyElseOffItsPath(t *testing.T) {
	skipAsRoot(t)
	fixture := newInstallerFixture(t)
	fixture.env = append(fixture.env, "KHAOS_TEST_UID=0")
	tools := filepath.Join(fixture.root, "tools")

	output, err := fixture.run(t, "--no-docker", "--prefix", tools)

	want := "add " + tools + " to the PATH of whoever uses it, or run:"
	if err != nil || !strings.Contains(output, want) {
		t.Errorf("%v\n%s", err, output)
	}
	if _, err := os.Lstat(filepath.Join(fixture.bin, "khaos")); err == nil {
		t.Error("there is a link on the PATH of root")
	}
	if left, err := os.ReadDir(
		filepath.Join(fixture.root, "home"),
	); err != nil || len(left) != 0 {
		t.Errorf("the home holds %v (%v)", left, err)
	}
}

func newFixtureWithoutDocker(
	t *testing.T, manager, script, checksum string,
) installerFixture {
	t.Helper()
	const (
		plugin  = "#!/bin/bash\n"
		install = `cp "$KHAOS_TEST_ROOT/docker" "$KHAOS_TEST_ROOT/bin/docker"
`
	)
	fixture := newInstallerFixture(t)
	fixture.command(
		t,
		"docker",
		`if [ "$1" = compose ]; then "$HOME/.docker/cli-plugins/docker-compose"; fi
`,
	)
	for from, to := range map[string]string{
		filepath.Join(fixture.bin, "docker"): filepath.Join(
			fixture.root, "docker",
		),
		filepath.Join(fixture.bin, "curl"): filepath.Join(
			fixture.bin, "curl-of-the-release",
		),
	} {
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(
		"/bin/sh", filepath.Join(fixture.bin, "sh"),
	); err != nil {
		t.Fatal(err)
	}
	fixture.command(
		t,
		"curl",
		`compose=https://github.com/docker/compose/releases/download
case "${!#}" in
    https://get.docker.com) cat "$KHAOS_TEST_ROOT/docker-script" ;;
    "$compose"/v*/docker-compose-linux-x86_64) cat "$KHAOS_TEST_ROOT/plugin" ;;
    "$compose"/v*/docker-compose-linux-x86_64.sha256) cat "$KHAOS_TEST_ROOT/plugin.sha256" ;;
    *) exec curl-of-the-release "$@" ;;
esac
`,
	)
	fixture.command(t, "sudo", `"$@"
`)
	fixture.command(t, manager, `echo "$*" >> "$KHAOS_TEST_ROOT/asked"
case "$*" in *docker*|*moby*) `+strings.TrimSpace(install)+` ;; esac
`)
	if script == "installs" {
		script = install
	}
	writeFile(t, filepath.Join(fixture.root, "docker-script"), script)
	writeFile(t, filepath.Join(fixture.root, "plugin"), plugin)
	if checksum == "" {
		checksum = fmt.Sprintf("%x", sha256.Sum256([]byte(plugin)))
	}
	writeFile(
		t, filepath.Join(fixture.root, "plugin.sha256"),
		checksum+" *docker-compose-linux-x86_64\n",
	)
	return fixture
}

func TestInstallerBringsDockerAndCompose(t *testing.T) {
	const thatRefuses = "exit 1\n"
	for name, each := range map[string]struct{ manager, script, packages string }{
		"with the script of Docker": {"apt-get", "installs", ""},
		"where that script refuses": {
			"apt-get", thatRefuses, " docker.io docker-cli\n",
		},
		"dnf where it refuses": {"dnf", thatRefuses, " moby-engine\n"},
		"apk":                  {"apk", "", " docker docker-cli-compose\n"},
		"pacman": {
			"pacman", "", " docker docker-buildx docker-compose\n",
		},
		"zypper": {
			"zypper", "", " docker docker-buildx docker-compose\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixtureWithoutDocker(
				t, each.manager, each.script, "",
			)

			output, err := fixture.run(t, "--prefix", fixture.prefix)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			if _, err := os.Stat(filepath.Join(
				fixture.root, "home/.docker/cli-plugins/docker-compose",
			)); err != nil {
				t.Error(err)
			}
			asked, err := os.ReadFile(filepath.Join(fixture.root, "asked"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if !strings.HasSuffix(string(asked), each.packages) ||
				each.packages == "" && len(asked) > 0 {
				t.Errorf("the package manager got %q", asked)
			}
		})
	}
}

func TestInstallerRefusesAComposeThatWasDamagedOnTheWay(t *testing.T) {
	fixture := newFixtureWithoutDocker(
		t, "apt-get", "installs", strings.Repeat("0", sha256.Size*2),
	)

	output, err := fixture.run(t, "--prefix", fixture.prefix)

	want := "docker-compose-linux-x86_64 does not match its checksum"
	if err == nil || !strings.Contains(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
	if _, err := os.Stat(
		filepath.Join(fixture.root, "home/.docker"),
	); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something of it was installed: %v", err)
	}
}

func TestInstallerGivesTheUserAccessToDocker(t *testing.T) {
	const (
		docker = `case "$1" in
    info) [ -e "$KHAOS_TEST_ROOT/allowed" ] || [ "${BY_ROOT:-}" = yes ] ;;
    context) echo unix:///var/run/docker.sock ;;
esac
`
		sudo = `echo "$*" >> "$KHAOS_TEST_ROOT/by-root"
if [ "$1" = env ]; then shift 2; fi
if [ "$1" = usermod ] && [ "$KHAOS_TEST_USERMOD" != yes ]; then exit 127; fi
case "$1" in usermod|addgroup) exit ;; esac
BY_ROOT=yes "$@"
`
	)

	for usermod, want := range map[string]string{
		"yes": "usermod -aG docker owner\nsetfacl ",
		"no":  "addgroup owner docker\nsetfacl ",
	} {
		t.Run("usermod "+usermod, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, "KHAOS_TEST_USERMOD="+usermod)
			fixture.command(t, "docker", docker)
			fixture.command(t, "sudo", sudo)
			fixture.command(t, "setfacl", ": > \"$KHAOS_TEST_ROOT/allowed\"\n")

			output, err := fixture.run(t, "--prefix", fixture.prefix)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			calls := readFile(t, filepath.Join(fixture.root, "by-root"))
			if !strings.Contains(calls, want) {
				t.Errorf("root ran %q", calls)
			}
		})
	}
}

func TestInstallerUsesNoFolderThatSudoKept(t *testing.T) {
	const (
		sudo, doas  = "SUDO_USER=newcomer", "DOAS_USER=newcomer"
		showFolders = `
echo "$CACHE_DIR"
echo "$CONFIG_DIR"
env | grep -E "^(HOME|XDG_|ZDOTDIR|GOPATH|GO.*CACHE|DOCKER_CONFIG)" | sort
`
	)
	skipAsRoot(t)
	realHome, mine := homeOfWhoeverRunsThis(t), t.TempDir()

	for name, each := range map[string]struct {
		env, home, folder, wantHome string
		staysInUse                  bool
	}{
		"sudo kept the home": {
			sudo, ofSomebodyElse, ofSomebodyElse, realHome, false,
		},
		"doas kept the home": {
			doas, ofSomebodyElse, ofSomebodyElse, realHome, false,
		},
		"sudo kept the other folders": {
			sudo, mine, ofSomebodyElse, mine, false,
		},
		"sudo kept folders that are not there yet": {
			sudo, mine, ofSomebodyElse + "/new", mine, false,
		},
		"sudo kept a folder that everybody may write to": {
			sudo, mine, "/var/tmp", mine, false,
		},
		"su kept the other folders": {
			"KHAOS_TEST_UID=0", mine, ofSomebodyElse, mine, false,
		},
		"the folders are mine":      {sudo, mine, mine, mine, true},
		"the folders would be mine": {sudo, mine, mine + "/new", mine, true},
		"there was no sudo": {
			"KHAOS_TEST_UID=1000", ofSomebodyElse, ofSomebodyElse,
			ofSomebodyElse, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, "HOME="+each.home, each.env)
			want := []string{
				each.wantHome + "/.cache", each.wantHome + "/.config",
			}
			if each.staysInUse {
				want = []string{each.folder, each.folder}
			}
			for _, variable := range []string{
				"DOCKER_CONFIG", "GOCACHE", "GOMODCACHE", "GOPATH", "HOME",
				"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR",
			} {
				switch {
				case variable == "HOME":
					want = append(want, "HOME="+each.wantHome)
				case each.staysInUse:
					want = append(want, variable+"="+each.folder)
				}
				if variable != "HOME" {
					fixture.env = append(
						fixture.env, variable+"="+each.folder,
					)
				}
			}

			output := fixture.runInsteadOfInstalling(
				t, showFolders, "--prefix", "/new/tools",
			)

			if got := strings.Fields(output); !slices.Equal(got, want) {
				t.Errorf("%q, want %q", got, want)
			}
		})
	}
}

func ownerOf(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file, isFile := info.Sys().(*syscall.Stat_t)
	if !isFile {
		t.Fatal("nothing says whose " + path + " is")
	}
	owner, err := user.LookupId(strconv.FormatUint(uint64(file.Uid), 10))
	if err != nil {
		t.Fatal(err)
	}
	return owner.Username
}

func TestInstallerAsksToBeRunByTheOwnerOfTheFolder(t *testing.T) {
	const (
		keptHome = "HOME=" + ofSomebodyElse
		root     = "KHAOS_TEST_UID=0"
	)
	skipAsRoot(t)
	owner := ownerOf(t, ofSomebodyElse)
	without := func(name, tool string) string {
		return "run this as " + name + ", without " + tool + ";"
	}

	for name, each := range map[string]struct {
		env, prefix, want string
	}{
		"a home that sudo kept": {
			"SUDO_USER=newcomer " + keptHome, "", without("newcomer", "sudo"),
		},
		"a home that doas kept": {
			"DOAS_USER=newcomer " + keptHome, "", without("newcomer", "doas"),
		},
		"a folder of the caller": {
			"SUDO_USER=" + owner + " " + root, ofSomebodyElse + "/new",
			without(owner, "sudo"),
		},
		"a link to one of a third user": {
			"SUDO_USER=newcomer " + root, "link", " belongs to " + owner + ";",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			if err := os.Remove(
				filepath.Join(fixture.bin, "mkdir"),
			); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(
				ofSomebodyElse, filepath.Join(fixture.root, "link"),
			); err != nil {
				t.Fatal(err)
			}
			fixture.env = append(fixture.env, strings.Fields(each.env)...)
			options := []string{"--no-docker"}
			if each.prefix != "" {
				options = append(options, "--prefix", each.prefix)
			}
			before := fixture.files(t)

			output, err := fixture.run(t, options...)

			if err == nil || !strings.Contains(output, each.want) ||
				!strings.Contains(output, "install failed") {
				t.Errorf("%v\n%s", err, output)
			}
			if after := fixture.files(t); !slices.Equal(after, before) {
				t.Errorf("it left %v", after)
			}
		})
	}
}

func TestInstallerSaysAfterSudoWhoCanWriteToADirectory(t *testing.T) {
	const (
		advice = " belongs to deploy; run this with %s -u deploy " +
			"or choose another directory with --prefix"
		nobody = " belongs to somebody without a name on this system; " +
			"choose another directory with --prefix"
	)

	for name, each := range map[string]struct{ caller, owner, want string }{
		"another user, through sudo": {
			"SUDO_USER=newcomer", "deploy", fmt.Sprintf(advice, "sudo"),
		},
		"another user, through doas": {
			"DOAS_USER=newcomer", "deploy", fmt.Sprintf(advice, "doas"),
		},
		"somebody without a name": {"SUDO_USER=newcomer", "UNKNOWN", nobody},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, "KHAOS_TEST_UID=0", each.caller)
			theirs := filepath.Join(fixture.root, "theirs")
			fixture.leaveToSomebodyElse(t, each.owner, theirs)
			before := fixture.files(t)

			output, err := fixture.run(t, "--prefix", theirs+"/new")

			want := "  x " + theirs + "/new" + each.want + "\nx install failed\n"
			if err == nil || !strings.HasSuffix(output, want) {
				t.Errorf("%v, want %q:\n%s", err, want, output)
			}
			if after := fixture.files(t); !slices.Equal(after, before) {
				t.Errorf("it left %v", after)
			}
		})
	}
}

func TestInstallerAsRootLinksOnlyIntoAFolderOfRoot(t *testing.T) {
	const linkInto = `
is_ours() { [ "$1" != "$KHAOS_TEST_ROOT/theirs" ]; }
others_can_change() { return 1; }
choose_link_dir
echo "$LINK_DIR"
`

	for uid, want := range map[string]string{"0": "bin", "1000": "theirs"} {
		t.Run(uid, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			theirs := filepath.Join(fixture.root, "theirs")
			if err := os.Mkdir(theirs, 0o700); err != nil {
				t.Fatal(err)
			}
			fixture.env = append(
				fixture.env, "KHAOS_TEST_UID="+uid,
				"PATH="+theirs+":"+fixture.bin,
			)

			output := fixture.runInsteadOfInstalling(
				t, linkInto, "--prefix", "/new/tools",
			)

			if got := strings.TrimSpace(
				output,
			); got != filepath.Join(fixture.root, want) {
				t.Errorf("the link goes into %s", got)
			}
		})
	}
}

func TestInstallerLetsEverybodyRunWhatRootInstallsForThem(t *testing.T) {
	for _, each := range []struct {
		uid, folder string
		mode        os.FileMode
	}{
		{"0", "new/bin", 0o755},
		{"0", "home/new/bin", 0o700},
		{"1000", "new/bin", 0o700},
	} {
		t.Run(each.uid+" into "+each.folder, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(
				fixture.env, "KHAOS_TEST_UID="+each.uid, "SUDO_USER=newcomer",
			)
			folder := filepath.Join(fixture.root, each.folder)

			if output, err := fixture.runWithAStrictUmask(
				t, folder,
			); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}

			for _, made := range []string{folder, filepath.Dir(folder)} {
				info, err := os.Stat(made)
				if err != nil {
					t.Fatal(err)
				}
				if mode := info.Mode().Perm(); mode != each.mode {
					t.Errorf("%s has %o, want %o", made, mode, each.mode)
				}
			}
		})
	}
}

func TestInstallerPutsKhaosIntoAFolderOfRootWithSudo(t *testing.T) {
	const (
		everybodyMayRun = 0o755
		writable        = 0o200
	)
	skipAsRoot(t)
	fixture := newInstallerFixture(t)
	ofRoot := filepath.Join(fixture.root, "of root")
	folder := filepath.Join(ofRoot, "tools")
	if err := os.Mkdir(ofRoot, 0o500); err != nil {
		t.Fatal(err)
	}
	fixture.leaveToSomebodyElse(t, "root", ofRoot)
	fixture.command(t, "sudo", `[ "$1" != true ] || exit 0
chmod -R u+w "$KHAOS_TEST_ROOT/of root"
"$@"
chmod -R u-w "$KHAOS_TEST_ROOT/of root"
`)
	t.Cleanup(func() {
		_ = os.Chmod(ofRoot, 0o700) //nolint:gosec
		_ = os.Chmod(folder, 0o700) //nolint:gosec
	})

	output, err := fixture.runWithAStrictUmask(t, folder)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}

	for _, made := range []string{folder, filepath.Join(folder, "khaos")} {
		info, err := os.Stat(made)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode|writable != everybodyMayRun {
			t.Errorf("%s has %o", made, mode)
		}
	}
}

func TestInstallerNamesADirectoryItCannotWriteTo(t *testing.T) {
	fixture := newInstallerFixture(t)
	fixture.env = append(fixture.env, "KHAOS_TEST_UID=0")
	file := filepath.Join(fixture.root, "file")
	writeFile(t, file, "")

	output, err := fixture.run(t, "--no-docker", "--prefix", file)

	want := "cannot write to " + file + "; choose another directory"
	if err == nil || !strings.Contains(output, want) ||
		!strings.Contains(output, "install failed") {
		t.Errorf("%v\n%s", err, output)
	}
}

func TestInstallerPutsNothingIntoAFolderWithTheNameOfTheProgram(
	t *testing.T,
) {
	fixture := newInstallerFixture(t)
	folder := filepath.Join(fixture.prefix, "khaos")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	before := fixture.files(t)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)

	want := folder + " is a folder; choose another directory with --prefix"
	if err == nil || !strings.Contains(output, want) {
		t.Errorf("%v\n%s", err, output)
	}
	if after := fixture.files(t); !slices.Equal(after, before) {
		t.Errorf("it left %v", after)
	}
}

func TestInstallerStoppedWhileItCopiesKeepsTheKhaosThatIsThere(
	t *testing.T,
) {
	const interrupted = 130
	letProgramsReceiveSignals(t)
	fixture := newInstallerFixture(t)
	installed := filepath.Join(fixture.prefix, "khaos")
	writeFile(t, installed, "the one from before")
	if err := os.Remove(filepath.Join(fixture.bin, "install")); err != nil {
		t.Fatal(err)
	}
	fixture.command(t, "install", `for target; do :; done
echo part > "$target"
kill -INT $PPID
`)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)

	var stopped *exec.ExitError
	if !errors.As(err, &stopped) || stopped.ExitCode() != interrupted {
		t.Fatalf("%v\n%s", err, output)
	}
	if text := readFile(t, installed); text != "the one from before" {
		t.Errorf("khaos says %q", text)
	}
	if left, err := os.ReadDir(fixture.prefix); err != nil ||
		len(left) != 1 {
		t.Errorf("%v is left behind (%v)", left, err)
	}
}

func TestInstallerAsksZshWhereItKeepsItsFiles(t *testing.T) {
	fixture, _ := newFixtureThatClones(t)
	fixture.offersGo(t)
	fixture.command(t, "go", goStub("1.20.14"))
	fixture.env = append(fixture.env, "KHAOS_TEST_GO=1", "SHELL=/bin/zsh")
	fixture.command(t, "zsh", `echo "a greeting from .zshenv"
ZDOTDIR="${XDG_CONFIG_HOME:-$HOME/.config}/of zsh"
eval "$2"
`)
	home := filepath.Join(fixture.root, "home")
	settings := filepath.Join(home, ".config", "of zsh", ".zshrc")
	writeFile(t, settings, "# mine\n")

	output, err := fixture.pipe(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if text := readFile(t, settings); !strings.Contains(text, "export PATH=") {
		t.Errorf("the file that zsh reads says %q\n%s", text, output)
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); err == nil {
		t.Error("there is a file that this zsh never reads")
	}
}

func TestInstallerFinishesWithoutADirectoryItMayWriteTo(t *testing.T) {
	fixture := newInstallerFixture(t)
	fixture.leaveNoDirectoryToLinkInto(t)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if !strings.Contains(output, "open a new one") {
		t.Errorf("nothing says how to find khaos:\n%s", output)
	}
	terminal := exec.CommandContext(
		t.Context(), "/bin/bash", "-ic", "khaos version",
	)
	terminal.Env = fixture.env
	terminal.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if found, err := terminal.Output(); err != nil ||
		string(found) != "khaos fixture\n" {
		t.Fatalf("a new terminal says %q (%v)", found, err)
	}
}

func TestInstallerCleansUpEvenWhenItIsStoppedTwice(t *testing.T) {
	fixture := newInstallerFixture(t)
	if err := os.Remove(filepath.Join(fixture.bin, "rm")); err != nil {
		t.Fatal(err)
	}
	fixture.command(t, "rm", `kill $$
PATH=/usr/bin:/bin
exec rm "$@"
`)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	cache := filepath.Join(fixture.root, "cache")
	if left, err := os.ReadDir(cache); err != nil || len(left) != 0 {
		t.Errorf("%v is left behind (%v)", left, err)
	}
}

func TestInstallerCleansUpAfterASecondSignal(t *testing.T) {
	const secondSignal = keepsHome + `set -T
trap 'if [ "${FUNCNAME[0]-}" = finish ] && [ ! -e "$KHAOS_TEST_ROOT/second" ]; then
    : > "$KHAOS_TEST_ROOT/second"
    kill "-$KHAOS_TEST_SIGNAL" $$
fi' DEBUG
`
	letProgramsReceiveSignals(t)

	for signal, status := range map[string]int{
		"HUP": 129, "INT": 130, "TERM": 143,
	} {
		t.Run(signal, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			inTheCleanUp := filepath.Join(fixture.root, "second-signal")
			writeFile(t, inTheCleanUp, secondSignal)
			fixture.env = append(
				fixture.env,
				"KHAOS_TEST_SIGNAL="+signal, "BASH_ENV="+inTheCleanUp,
			)
			curl := filepath.Join(fixture.bin, "curl")
			if err := os.WriteFile(
				curl,
				[]byte("#!/bin/sh\nkill \"-$KHAOS_TEST_SIGNAL\" $PPID\n"),
				0o700, //nolint:gosec
			); err != nil {
				t.Fatal(err)
			}

			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			var stopped *exec.ExitError
			if !errors.As(err, &stopped) || stopped.ExitCode() != status {
				t.Fatalf("%v, want exit status %d\n%s", err, status, output)
			}
			if !strings.HasSuffix(
				strings.TrimSpace(output), "install failed",
			) {
				t.Errorf("the last words are not the usual ones:\n%s", output)
			}
			left, err := os.ReadDir(filepath.Join(fixture.root, "cache"))
			if err != nil || len(left) != 0 {
				t.Errorf("%v is left behind (%v)", left, err)
			}
			if _, err := os.Stat(
				filepath.Join(fixture.root, "second"),
			); err != nil {
				t.Error("there was no second signal")
			}
		})
	}
}

func TestInstallerSaysWhatIsLeftToDoWhenAFileCannotBeWritten(t *testing.T) {
	for shell, each := range map[string]struct{ file, advice string }{
		"bash": {".bashrc", "add that line and open a new one"},
		"sh":   {".profile", "add that line and log in again"},
		"ash":  {".profile", "add that line and log in again"},
		"dash": {".profile", "add that line and log in again"},
		"mksh": {".profile", "add that line and log in again"},
		"fish": {
			".config/fish/conf.d/khaos.fish",
			"add that line and open a new one",
		},
	} {
		t.Run(shell, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, "SHELL=/bin/"+shell)
			takenByAFolder := filepath.Join(fixture.root, "home", each.file)
			if err := os.MkdirAll(takenByAFolder, 0o700); err != nil {
				t.Fatal(err)
			}
			fixture.leaveNoDirectoryToLinkInto(t)

			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			for _, want := range []string{
				"cannot write to " + takenByAFolder + ". Add this line",
				"yet; " + each.advice + ", or run:",
			} {
				if !strings.Contains(output, want) {
					t.Errorf("the output does not say %q:\n%s", want, output)
				}
			}
		})
	}
}

func TestInstallerLeavesTheSettingsOfOtherShellsToTheirUser(t *testing.T) {
	fixture := newInstallerFixture(t)
	fixture.env = append(fixture.env, "SHELL=/usr/bin/tcsh")
	fixture.leaveNoDirectoryToLinkInto(t)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	want := "add " + fixture.prefix +
		" to the front of the PATH in the settings of tcsh yourself"
	if !strings.Contains(output, want) ||
		strings.Contains(output, "export PATH=") {
		t.Errorf("the output does not only say %q:\n%s", want, output)
	}
	home := filepath.Join(fixture.root, "home")
	if left, err := os.ReadDir(home); err != nil || len(left) != 1 {
		t.Errorf("the home holds %v (%v)", left, err)
	}
}

func TestInstallerNamesTheRecipesOnlyToWhoeverCanUseThem(t *testing.T) {
	const reads = "[ \"$1\" = --list ] && [ -f go.mod ]\n"

	for name, each := range map[string]struct {
		just    string
		hasGo   bool
		runs    []string
		isNamed bool
	}{
		"no just":                 {"", true, nil, false},
		"a just that reads them":  {reads, true, nil, true},
		"a just too old for them": {"exit 1\n", true, nil, false},
		"no go for them":          {reads, false, nil, false},
		"a branch that was cloned for this build": {
			reads, true, []string{"KHAOS_SOURCE_DIR=", "KHAOS_REF=next"}, false,
		},
		"the home of root, after sudo": {
			reads, true,
			[]string{"KHAOS_TEST_UID=0", "SUDO_USER=newcomer"},
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.offersGo(t)
			fixture.command(t, "git", gitThatClones)
			checkout := filepath.Join(fixture.root, "home", "my khaos")
			writeFile(
				t, filepath.Join(checkout, "go.mod"),
				"module github.com/CarterPerez-dev/khaos\n",
			)
			fixture.env = append(
				fixture.env, "KHAOS_SOURCE_DIR="+checkout,
				"KHAOS_TEST_MISSING_RELEASE=1", "KHAOS_TEST_GO=1",
			)
			fixture.env = append(fixture.env, each.runs...)
			if each.just != "" {
				fixture.command(t, "just", each.just)
			}
			if each.hasGo {
				fixture.command(t, "go", goStub("1.26.5"))
			}

			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			recipes := "cd " + strings.ReplaceAll(checkout, " ", `\ `) +
				" && just\n"
			if named := strings.Contains(
				output, recipes,
			); named != each.isNamed ||
				named != strings.Contains(output, "dev commands") {
				t.Errorf("the recipes are named: %v\n%s", named, output)
			}
		})
	}
}

func TestInstallerTellsWhoeverBecameRootWhoCanRunKhaos(t *testing.T) {
	const told = "khaos is installed for owner only; to use it as newcomer, " +
		"run the installer again without "

	for name, each := range map[string]struct {
		caller        string
		outsideOfHome bool
		hasNoLink     bool
		want          []string
	}{
		"sudo": {
			"SUDO_USER=newcomer", false, false, []string{told + "sudo"},
		},
		"doas": {
			"DOAS_USER=newcomer", false, false, []string{told + "doas"},
		},
		"su": {
			"USER=newcomer", false, false, []string{told + "su"},
		},
		"the owner is the caller":   {"SUDO_USER=owner", false, false, nil},
		"a folder outside the home": {"SUDO_USER=newcomer", true, false, nil},
		"no terminal finds it": {
			"SUDO_USER=newcomer", false, true, []string{
				told + "sudo",
				"if a terminal of owner does not find khaos, run:",
			},
		},
		"no terminal finds it, outside the home": {
			"SUDO_USER=newcomer", true, true,
			[]string{"if your terminal does not find khaos, run:"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			fixture.env = append(fixture.env, each.caller)
			if strings.HasPrefix(each.caller, "USER=") {
				fixture.env = append(fixture.env, "KHAOS_TEST_UID=0")
			}
			prefix := fixture.prefix
			if each.outsideOfHome {
				prefix = filepath.Join(fixture.root, "tools")
			}
			if each.hasNoLink {
				fixture.leaveNoDirectoryToLinkInto(t)
			}

			output, err := fixture.run(t, "--no-docker", "--prefix", prefix)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			isPrivate := slices.ContainsFunc(
				each.want, func(want string) bool {
					return strings.HasPrefix(want, told)
				},
			)
			if times := strings.Count(
				output, "is installed for",
			); times > 1 || times == 1 != isPrivate {
				t.Errorf("says %d times whose it is:\n%s", times, output)
			}
			for _, want := range each.want {
				if !strings.Contains(output, want) {
					t.Errorf("the output does not say %q:\n%s", want, output)
				}
			}
		})
	}
}

func TestInstallerTakesOverTheLinkOfAnEarlierPrefix(t *testing.T) {
	fixture := newInstallerFixture(t)
	tools := filepath.Join(fixture.root, "tools")

	for _, prefix := range []string{fixture.prefix, tools} {
		output, err := fixture.run(t, "--no-docker", "--prefix", prefix)
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		fixture.env = append(fixture.env, "PATH="+fixture.bin+":"+tools)
	}

	link := filepath.Join(fixture.bin, "khaos")
	if target, err := os.Readlink(link); err != nil ||
		target != filepath.Join(tools, "khaos") {
		t.Errorf("the link leads to %q (%v)", target, err)
	}
}

func TestInstallerGoesNextToAKhaosForEverybody(t *testing.T) {
	const another = "#!/bin/bash\necho another\n"
	for _, folder := range []string{"earlier", "bin"} {
		t.Run(folder, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			other := filepath.Join(fixture.root, folder, "khaos")
			if err := os.MkdirAll(filepath.Dir(other), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(
				other, []byte(another), 0o700, //nolint:gosec
			); err != nil {
				t.Fatal(err)
			}
			fixture.env = append(
				fixture.env, "PATH="+filepath.Dir(other)+":"+fixture.bin,
			)

			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			want := "typing khaos in this terminal still runs " + other +
				"; open a new one, and delete that file if it runs there too"
			if !strings.Contains(output, want) {
				t.Errorf("the output does not say %q:\n%s", want, output)
			}
			if text := readFile(t, other); text != another {
				t.Errorf("the other one says %q", text)
			}
			if _, err := os.Lstat(
				filepath.Join(fixture.bin, "khaos"),
			); folder != "bin" &&
				err == nil {
				t.Error("there is a link that nobody finds")
			}
			line := `export PATH="` + fixture.prefix + `:$PATH"`
			if rc := readFile(
				t, filepath.Join(fixture.root, "home/.bashrc"),
			); !strings.Contains(rc, line) {
				t.Errorf("a new terminal does not find it either: %q", rc)
			}
		})
	}
}

func TestInstallerNamesTheOtherKhaosThatComesFirstOnThePath(t *testing.T) {
	fixture := newInstallerFixture(t)
	other := filepath.Join(fixture.root, "earlier", "khaos")
	writeFile(t, other, "#!/bin/bash\necho another\n")
	if err := os.Chmod(other, 0o700); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	fixture.env = append(
		fixture.env,
		"PATH="+filepath.Dir(other)+":"+fixture.prefix+":"+fixture.bin,
	)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)

	want := other +
		" comes first on your PATH, so typing khaos still runs that one"
	if err != nil || !strings.Contains(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
}

func TestInstallerPutsNoLinkIntoAFolderWithTheNameOfTheProgram(
	t *testing.T,
) {
	fixture := newInstallerFixture(t)
	folder := filepath.Join(fixture.bin, "khaos")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil || !strings.Contains(output, "khaos is ready.") {
		t.Errorf("%v\n%s", err, output)
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) > 0 {
		t.Errorf("the folder holds %v (%v)", entries, err)
	}
}

func TestInstallerDoesNotTakePodmanForDocker(t *testing.T) {
	fixture := newInstallerFixture(t)
	fixture.command(t, "docker", `echo "podman version 6.2.1"
`)

	output, err := fixture.run(t, "--prefix", fixture.prefix)

	want := "docker is podman on this machine"
	if err == nil || !strings.Contains(output, want) {
		t.Errorf("%v, want %q:\n%s", err, want, output)
	}
}

func TestInstallerNamesACacheFolderItCannotWriteTo(t *testing.T) {
	fixture := newInstallerFixture(t)
	takenByAFile := filepath.Join(fixture.root, "cache")
	if err := os.WriteFile(takenByAFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err == nil {
		t.Fatalf("an installation without a cache succeeded:\n%s", output)
	}
	want := "cannot write to " + takenByAFile +
		"; give the folder back to your user or set XDG_CACHE_HOME"
	if !strings.Contains(output, want) {
		t.Errorf("the output does not say %q:\n%s", want, output)
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if last := lines[len(lines)-1]; !strings.Contains(
		last, "install failed",
	) {
		t.Errorf("the last words are %q", last)
	}
}

func TestInstallerFallsBackToWget(t *testing.T) {
	fixture := newInstallerFixture(t)
	if err := os.Remove(filepath.Join(fixture.bin, "curl")); err != nil {
		t.Fatal(err)
	}
	fixture.command(t, "wget", `[ "$1" = -qO ] || exit 2
case "$3" in
    */checksums.txt) cp "$KHAOS_TEST_ROOT/checksums.txt" "$2" ;;
    *) cp "$KHAOS_TEST_ROOT/release.tar.gz" "$2" ;;
esac
`)
	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil || !strings.Contains(output, "khaos is ready.") {
		t.Fatalf("wget fallback failed: %v\n%s", err, output)
	}
}

func TestInstallerLeavesAnotherFileAtThePlaceOfItsLink(t *testing.T) {
	fixture := newInstallerFixture(t)
	other := filepath.Join(fixture.bin, "khaos")
	writeFile(t, other, "another")

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil {
		t.Errorf("%v\n%s", err, output)
	}
	if text := readFile(t, other); text != "another" {
		t.Errorf("it says %q", text)
	}
}

func TestInstallerRefusesBrokenReleaseAndUnsupportedPlatform(t *testing.T) {
	for scenario, want := range map[string]string{
		"broken executable": "does not start, so it was not installed",
		"macOS":             "Docker Engine on Linux. Run this in a Linux VM",
		"architecture":      "unsupported arch: ppc64le",
		"remote Docker":     "they stay as they are: tcp://example.invalid:2376",
	} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			switch scenario {
			case "broken executable":
				fixture.archive(t, "#!/bin/bash\nexit 19\n")
			case "macOS":
				fixture.env = append(fixture.env, "KHAOS_TEST_SYSTEM=Darwin")
			case "architecture":
				fixture.env = append(fixture.env, "KHAOS_TEST_ARCH=ppc64le")
			case "remote Docker":
				fixture.env = append(
					fixture.env,
					"DOCKER_HOST=tcp://example.invalid:2376",
					"KHAOS_TEST_DOCKER_FAILURE=1",
				)
			}
			output, err := fixture.run(t, "--prefix", fixture.prefix)
			if err == nil ||
				!strings.HasSuffix(output, want+"\nx install failed\n") {
				t.Fatalf("%v, want %q: %s", err, want, output)
			}
			if _, err := os.Stat(fixture.prefix); !os.IsNotExist(err) {
				t.Fatal("refused setup installed an executable")
			}
		})
	}
}
