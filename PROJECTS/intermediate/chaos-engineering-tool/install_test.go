// ©AngelaMos | 2026
// install_test.go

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
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const (
	keepsHome      = "readonly HOME\n"
	ofSomebodyElse = "/usr"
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
		"awk", "basename", "bash", "cat", "chmod", "cp", "date", "dirname",
		"env", "grep", "head", "install", "ln", "mkdir", "mktemp", "mv", "rm",
		"sha256sum", "sort", "tar", "gzip",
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
			"KHAOS_TEST_ROOT=" + root,
			"BASH_ENV=" + filepath.Join(root, "keeps-home"),
		},
	}
	writeFile(t, filepath.Join(root, "keeps-home"), keepsHome)
	fixture.command(t, "id", `if [ "$1" = -un ]; then echo owner; exit; fi
echo "${KHAOS_TEST_UID:-1000}"
`)
	fixture.command(t, "uname", `case "$1" in
-s) printf '%s\n' "${KHAOS_TEST_SYSTEM:-Linux}" ;;
-m) printf '%s\n' "${KHAOS_TEST_ARCH:-x86_64}" ;;
esac
`)
	fixture.command(t, "curl", `cat >/dev/null
destination=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output) destination="$2"; shift 2 ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
case "$url" in
    */checksums.txt) cp "$KHAOS_TEST_ROOT/checksums.txt" "$destination" ;;
    */khaos_linux_amd64.tar.gz)
        [ "${KHAOS_TEST_MISSING_RELEASE:-0}" = 0 ] || exit 22
        cp "$KHAOS_TEST_ROOT/release.tar.gz" "$destination"
        ;;
    *) exit 22 ;;
esac
`)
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
	path := filepath.Join(f.root, "release.tar.gz")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{
		Name: "khaos", Mode: 0o755, Size: int64(len(body)),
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
	checksum := fmt.Sprintf("%x  khaos_linux_amd64.tar.gz\n",
		sha256.Sum256(contents))
	if err := os.WriteFile(filepath.Join(f.root, "checksums.txt"),
		[]byte(checksum), 0o600); err != nil {
		t.Fatal(err)
	}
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
	for _, args := range [][]string{
		{"--help"},
		{"--unknown"},
		{"--prefix"},
		{"--version"},
		{"--prefix="},
		{"--prefix", ""},
		{"--prefix", "one:two"},
		{"--version=not-a-tag"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fixture := newInstallerFixture(t)
			output, err := fixture.run(t, args...)
			if (err == nil) != (args[0] == "--help") {
				t.Fatalf("exit = %v: %s", err, output)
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

// A terminal starts a bash that reads .bashrc. A login reads only the first of
// .bash_profile, .bash_login and .profile that exists, so creating one of them
// can switch off another.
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

// bash, sh and zsh leave the tilde in --prefix=~/bin as it is, and a relative
// directory on PATH is another one after every cd.
func TestInstallerRefusesADirectoryThatIsNotAbsolute(t *testing.T) {
	for _, directory := range []string{"~/bin", "bin", "./bin", "../bin"} {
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
				before := fixture.files(t)

				output, err := fixture.run(
					t, append([]string{"--no-docker"}, given.args...)...,
				)
				if err == nil ||
					!strings.Contains(output, "must be an absolute directory") {
					t.Fatalf("%v\n%s", err, output)
				}
				if after := fixture.files(t); !slices.Equal(after, before) {
					t.Fatalf("a refused directory left %v", after)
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

// What a package manager prints on stdout is not what the installer says, and
// `installer | something` must not read it as that.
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
	// openSUSE has a rule in sudoers that makes -v ask for a password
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
	const cause = "wget: unable to resolve host address 'go.dev'"

	fixture := newInstallerFixture(t)
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	fixture.env = append(fixture.env, "KHAOS_SOURCE_DIR="+source)
	if err := os.Remove(filepath.Join(fixture.bin, "curl")); err != nil {
		t.Fatal(err)
	}
	fixture.command(t, "wget", `for option in "$@"; do
    case "$option" in -q|--quiet) exit 4 ;; esac
done
echo "`+cause+`" >&2
exit 4
`)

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
	if err == nil || !strings.Contains(output, "Checksum mismatch") {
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
	clone := filepath.Join(
		fixture.root, "cache", "khaos", "install", "source", "main",
	)
	return fixture, clone
}

func (f installerFixture) pipe(t *testing.T) (string, error) {
	t.Helper()
	script, err := os.Open(f.script)
	if err != nil {
		t.Fatal(err)
	}
	defer script.Close()
	install := exec.CommandContext(
		t.Context(), "/bin/bash", "-s", "--", "--no-docker",
		"--prefix", f.prefix,
	)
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

// git takes the rest of an interrupted clone for one that is up to date, without
// a file in it.
func TestInstallerReplacesACloneThatWasInterrupted(t *testing.T) {
	fixture, clone := newFixtureThatClones(t)
	if err := os.MkdirAll(filepath.Join(clone, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	output, err := fixture.pipe(t)
	if err != nil || !strings.Contains(output, "khaos from the clone") {
		t.Fatalf("%v\n%s", err, output)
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

	if output, err := fixture.pipe(t); err == nil {
		t.Fatalf("an installation without a clone succeeded:\n%s", output)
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
	fixture.command(t, "git", `case "$*" in
    *"get-url origin") echo https://github.com/CarterPerez-dev/khaos.git ;;
    *--show-current) echo main ;;
    *" clone "*|"clone "*) exit 1 ;;
esac
`)
	if output, err := fixture.pipe(t); err != nil {
		t.Errorf(
			"a clone of an earlier installer is not used: %v\n%s",
			err,
			output,
		)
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
	answer, err := exec.CommandContext(
		t.Context(), "/bin/bash", "-c", "unset HOME; echo ~",
	).Output()
	if err != nil {
		t.Fatal(err)
	}
	realHome, mine := strings.TrimSpace(string(answer)), t.TempDir()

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

func TestInstallerAsksToBeRunWithoutSudo(t *testing.T) {
	const keptHome = "HOME=" + ofSomebodyElse
	skipAsRoot(t)

	for name, each := range map[string]struct {
		caller, env, tool string
		options           []string
	}{
		"a home that sudo kept": {"SUDO_USER", keptHome, "sudo", nil},
		"a home that doas kept": {"DOAS_USER", keptHome, "doas", nil},
		"a folder of somebody else": {
			"SUDO_USER", "KHAOS_TEST_UID=0", "sudo",
			[]string{"--prefix", ofSomebodyElse + "/new"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			if err := os.Remove(
				filepath.Join(fixture.bin, "mkdir"),
			); err != nil {
				t.Fatal(err)
			}
			fixture.env = append(
				fixture.env, each.env, each.caller+"=newcomer",
			)
			before := fixture.files(t)

			output, err := fixture.run(
				t, append([]string{"--no-docker"}, each.options...)...,
			)

			if err == nil || !strings.Contains(
				output, "run this as newcomer, without "+each.tool+";",
			) || !strings.Contains(output, "install failed") {
				t.Errorf("%v\n%s", err, output)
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
	fixture := newInstallerFixture(t)
	fixture.env = append(fixture.env, "SHELL=/bin/zsh")
	fixture.command(t, "zsh", `echo "a greeting from .zshenv"
ZDOTDIR="$HOME/of zsh"
eval "$2"
`)
	home := filepath.Join(fixture.root, "home")
	writeFile(t, filepath.Join(home, "of zsh", ".zshrc"), "# mine\n")

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if text := readFile(
		t, filepath.Join(home, "of zsh", ".zshrc"),
	); !strings.Contains(text, "export PATH=") {
		t.Errorf("the file that zsh reads says %q", text)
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
			// Not in bash, which would read BASH_ENV as well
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
	const (
		recipes = "Recipes: just build"
		reads   = "[ \"$1\" = --list ] && [ -f go.mod ]\n"
	)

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
		"the home of root, after sudo": {
			reads, true,
			[]string{"KHAOS_TEST_UID=0", "SUDO_USER=newcomer"},
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			checkout := filepath.Join(fixture.root, "home", "khaos")
			writeFile(
				t, filepath.Join(checkout, "go.mod"),
				"module github.com/CarterPerez-dev/khaos\n",
			)
			writeFile(t, filepath.Join(checkout, "cmd/khaos/main.go"), "")
			fixture.env = append(fixture.env, "KHAOS_SOURCE_DIR="+checkout)
			fixture.env = append(fixture.env, each.runs...)
			if each.just != "" {
				fixture.command(t, "just", each.just)
			}
			if each.hasGo {
				fixture.command(t, "go", "exit 1\n")
			}

			output, err := fixture.run(
				t, "--no-docker", "--prefix", fixture.prefix,
			)
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			if named := strings.Contains(
				output, recipes,
			); named != each.isNamed {
				t.Errorf("the recipes are named: %v\n%s", named, output)
			}
		})
	}
}

func TestInstallerTellsWhoeverUsedSudoOrDoasWhoCanRunKhaos(t *testing.T) {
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

func TestInstallerNamesTheOtherKhaosThatComesFirstOnThePath(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	fixture := newInstallerFixture(t)
	earlier := filepath.Join(fixture.root, "earlier")
	other := filepath.Join(earlier, "khaos")
	if err := os.Mkdir(earlier, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		other, []byte("#!/bin/bash\necho another\n"), 0o700, //nolint:gosec
	); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(earlier, 0o500); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(earlier, 0o700) }) //nolint:gosec
	fixture.env = append(fixture.env, "PATH="+earlier+":"+fixture.bin)

	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err == nil {
		t.Fatalf("an installation that nobody would run succeeded:\n%s", output)
	}
	want := "Another khaos executable shadows the installation on PATH: " + other
	if !strings.Contains(output, want) {
		t.Errorf("the output does not say %q:\n%s", want, output)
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
	fixture.command(t, "wget", `destination=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-document=*) destination="${1#*=}" ;;
        http*) url="$1" ;;
    esac
    shift
done
case "$url" in
    */checksums.txt) cp "$KHAOS_TEST_ROOT/checksums.txt" "$destination" ;;
    *) cp "$KHAOS_TEST_ROOT/release.tar.gz" "$destination" ;;
esac
`)
	output, err := fixture.run(t, "--no-docker", "--prefix", fixture.prefix)
	if err != nil || !strings.Contains(output, "Installed khaos") {
		t.Fatalf("wget fallback failed: %v\n%s", err, output)
	}
}

func TestInstallerRefusesBrokenReleaseAndUnsupportedPlatform(t *testing.T) {
	for _, scenario := range []string{"broken executable", "macOS", "architecture", "remote Docker"} {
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
			if err == nil {
				t.Fatalf("invalid installation reported success: %s", output)
			}
			if _, err := os.Stat(fixture.prefix); !os.IsNotExist(err) {
				t.Fatal("refused setup installed an executable")
			}
		})
	}
}
