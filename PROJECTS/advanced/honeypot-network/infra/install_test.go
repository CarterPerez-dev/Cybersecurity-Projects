/*
©AngelaMos | 2026
install_test.go

Runs install.sh on a machine whose curl, git and go only pretend

newMachine makes that machine in a temporary folder. The scripts in fakeTools
stand in for all that would use the network, compile, or need root. HOME is
read-only while install.sh runs, because the script can fall back to the real
home of whoever runs the tests. runInsteadOfInstalling lifts that, but it
leaves out the last line of the script, which starts the installation.

Tests:
  New terminals find hive by its bare name, and startup files keep working
  A clone is used, updated or made, and one that was changed is kept
  Missing tools and Go are fetched, and Go is gone again after the build
  A run that fails or is stopped keeps the old hive and leaves no files behind
  A folder of somebody else stays untouched, also under sudo and doas
  The commands that it prints can be pasted

Connects to:
  install.sh - the script under test
*/

package infra

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	timeLimit = time.Minute

	fromAClone = `exec bash "$PROJECT/install.sh"`
	fromAPipe  = `exec bash -s < <(cat "$PROJECT/install.sh") -- `

	repository = "https://github.com/CarterPerez-dev/Cybersecurity-Projects.git"
	clonedTo   = ".cache/hive-src/PROJECTS/advanced/honeypot-network"
	snapDocker = "snap/bin/docker"

	ofSomebodyElse = "/usr"

	exportLine    = `export PATH="%s:$PATH"`
	fishLine      = `contains -- "%[1]s" $PATH; or set -gx PATH "%[1]s" $PATH`
	cannotWrite   = "cannot write to %s. Add this line to it yourself:  %s\n"
	cannotInstall = "  x cannot write to %s; choose another directory " +
		"with --prefix\nx install failed\n"

	fakeTools = `
fake() {
	{ echo "#!/usr/bin/env bash"; cat; } >"$ROOT/$1"
	chmod +x "$ROOT/$1"
}
fake tools/id <<'END'
case $1 in -un) echo owner ;; -u) echo "${ID:-1000}" ;; UNKNOWN) exit 1 ;; esac
END
fake tools/stat <<'END'
case ":$THEIRS:$SHARED:" in *":${!#}:"*) echo "${OWNER:-root}"; exit ;; esac
PATH=/usr/bin:/bin
exec stat "$@"
END
fake tools/chown <<<'printf "%s\n" "$@"'
fake tools/just <<<'echo "just in $PWD"'
fake tools/docker <<<'[ -f "$3" ] && echo "docker $*"'
fake docker-from-snap <<<'[[ $3 != "$HOME"/.* && -f $3 ]] && echo "docker $*"'
fake tools/getent <<'END'
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::$ROOT/other/newcomer:/bin/bash"
END
fake tools/install <<'END'
[ -z "$COPY_ENDS_WITH" ] || { echo part >"${!#}"; eval "$COPY_ENDS_WITH"; }
PATH=/usr/bin:/bin
exec install "$@"
END
fake tools/rm <<'END'
[ ! -f "$(dirname "${!#}")" ] || { echo "rm of macOS: Not a directory"; exit 1; }
PATH=/usr/bin:/bin
exec rm "$@"
END
fake tools/curl <<'END'
[ -z "$OFFLINE" ] || exit 6
for argument; do
	case $previous in
	-o) [ -z "$IS_A_SNAP" ] || exit 23; exec >"$argument" ;;
	-w) WRITE_OUT=$argument ;;
	esac
	previous=$argument
done
case $* in
*" https://go.dev/VERSION"*) printf 'go1.99.0\ntime 2026-01-01\n' ;;
*" https://dl.google.com/go/go1.99.0."*.sha256*)
	if [ -n "$DAMAGED" ]; then echo 0123; else cat "$ROOT/go.sum"; fi ;;
*" https://dl.google.com/go/go1.99.0."*.tar.gz*) cat "$ROOT/go.tgz" ;;
*) exit 22 ;;
esac
printf %s "$WRITE_OUT"
END
fake wget <<<'[ "$1" = -qO ] && exec "$ROOT/curl" -- "$3" >"$2"'
fake shasum <<<'[ "$1 $2" = "-a 256" ] && exec "$ROOT/sha256sum" "$3"'
fake uname <<<'if [ "$1" = -s ]; then echo ${SYSTEM% *}; else echo ${SYSTEM#* }; fi'
fake tools/git <<'END'
[ -d "$PWD" ] || exit 128
echo "$*" >>"$ROOT/git-calls"
[ "$3" != pull ] || exit "${PULL_EXITS_WITH:-0}"
[ "$3" != sparse-checkout ] || exit "${SPARSE_CHECKOUT_EXITS_WITH:-0}"
[ "$1" = clone ] || exit 0
[ ! -e "${!#}" ] || exit 128
case $NO_SPARSE_CLONES$* in yes*" --sparse "*) exit 129 ;; esac
case $* in *" core.autocrlf=false "*) end= ;; *) end=$'\r' ;; esac
project=${!#}/PROJECTS/advanced/honeypot-network
mkdir -p "$project"
echo "module github.com/CarterPerez-dev/${CLONED:-hive}$end" >"$project/go.mod"
[ -z "$INTERRUPTED" ] || exit 130
mkdir -p "$project/cmd/hive"
touch "$project/dev.compose.yml"
END
fake tools/go <<'END'
case $0 in */go/bin/go) GO_VERSION=1.99.0 ;; esac
case $GOROOT$GOTOOLCHAIN$GO111MODULE$GOWORK in *broken*) exit 2 ;; esac
case $GOEXPERIMENT$GOTMPDIR$GOAMD64$GOARM64 in *broken*) exit 2 ;; esac
case "$1 $2" in
"env GOVERSION")
	[ "$PWD" = / ] || [ "$GO_VERSION" = 1.99.0 ] || exit 1
	echo "go$GO_VERSION"; exit ;;
"env "*) echo "$2"; exit ;;
esac
[ "$CGO_ENABLED $GOOS $GOARCH" = "0 GOHOSTOS GOHOSTARCH" ] || exit 1
case "$GOFLAGS $*" in -mod=vendor*-mod=readonly*) ;; -mod=vendor*) exit 1 ;; esac
cache=${GOCACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/go-build}
case $cache in /*) ;; *) exit 1 ;; esac
echo "go$GO_VERSION in $PWD: $*" >"$ROOT/go-calls"
case " $CANNOT_BUILD " in *" $GO_VERSION "*) exit 1 ;; esac
[ -d "${!#}" ] && mktemp -d >/dev/null || exit 1
module=${GOMODCACHE:-${GOPATH:-$HOME/go}/pkg/mod}/dependency
mkdir -p "$module" "$cache" "${XDG_CONFIG_HOME:-$HOME/.config}/go"
mkdir -p "${GOPATH:-$HOME/go}/pkg/sumdb"
echo code >"$module/code.go"
[ -z "$GOPATH" ] || [ "$GOFLAGS" = -modcacherw ] || chmod 500 "$module"
while [ "$1" != -o ]; do shift; done
printf '#!/bin/sh\necho installed\n%s\n' "$HIVE_ENDS_WITH" >"$2"
chmod +x "$2"
[ -z "$CTRL_C" ] || { trap '' INT; kill -INT 0; }
END
fake zsh <<'END'
echo "a greeting from .zshenv"
eval "$ZSHENV"
eval "$2"
END
echo "readonly HOME" >"$ROOT/keeps-home"
cat "$ROOT/keeps-home" - >"$ROOT/several-owners" <<'END'
[() {
	case $1:${THEIRS-}: in
	!:*) shift; ! [ "$@"; return ;;
	-[Ow]*":$2:"*) return 1 ;;
	esac
	case $1:${SHARED-}: in -O*":$2:"*) return 1 ;; esac
	builtin [ "$@"
}
END
cat "$ROOT/keeps-home" - >"$ROOT/two-signals" <<'END'
go() { [ "$1" = env ] && echo go1.26.0 || kill "-$SIGNAL" $$; }
set -T
trap '[ "${FUNCNAME[0]-}" != finish ] || kill "-$SIGNAL" $$' DEBUG
END
fake stopped-rm <<<'kill $$; PATH=/usr/bin:/bin; exec rm "$@"'
fake as-root <<<'export AS_ROOT=yes; exec "$@"'
fake another-hive <<<'echo another'
fake package-manager <<'END'
echo "Reading package lists..."
echo "${0##*/} $*" >>"$ROOT/packages"
[ "$AS_ROOT" = yes ] || [ "${0##*/}" = brew ] || exit 100
[ -z "$PACKAGES_ARE_GONE" ] || exit 1
[ "$*" != "update -y" ] || exit "${UPDATE_EXITS_WITH:-0}"
for package; do
	[ ! -e "$ROOT/$package.deb" ] || mv "$ROOT/$package.deb" "$ROOT/tools/$package"
done
[ -z "$CTRL_C" ] || { trap '' INT; kill -INT 0; }
exit "${INSTALL_EXITS_WITH:-0}"
END
mkdir -p "$ROOT/snap/bin" "$ROOT/go/bin"
cp "$ROOT/tools/go" "$ROOT/go/bin/go"
tar -czf "$ROOT/go.tgz" -C "$ROOT" go
sha256sum <"$ROOT/go.tgz" | cut -d' ' -f1 >"$ROOT/go.sum"
`
)

type moves map[string]string

var (
	statusOf = map[string]int{"HUP": 129, "INT": 130, "TERM": 143}

	dockerFromSnap = moves{
		"tools/docker": "docker", "docker-from-snap": snapDocker,
	}
)

type machine struct {
	root  string
	home  string
	tools string
	other string
	env   []string
}

func newMachine(t *testing.T) *machine {
	t.Helper()

	root := t.TempDir()
	m := &machine{
		root:  root,
		home:  filepath.Join(root, "my home"),
		tools: filepath.Join(root, "tools"),
		other: filepath.Join(root, "other"),
		env:   []string{"GO_VERSION=1.26.0", "OFFLINE=yes"},
	}
	for _, dir := range []string{m.home, m.tools, m.other} {
		require.NoError(t, os.Mkdir(dir, 0o750))
	}
	for _, name := range []string{
		"basename", "bash", "cat", "chmod", "cp", "cut", "date", "dirname",
		"du", "grep", "gzip", "head", "mkdir", "mktemp", "mv", "sed",
		"sha256sum", "sort", "tar", "touch", "uname",
	} {
		tool, err := exec.LookPath(name)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(tool, filepath.Join(m.tools, name)))
	}
	output, err := m.run(fakeTools)
	require.NoError(t, err, output)
	return m
}

func (m *machine) run(script string) (string, error) {
	project, err := filepath.Abs("..")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Stdin = strings.NewReader(script)
	cmd.Dir = m.other
	cmd.Env = append([]string{
		"HOME=" + m.home, "SHELL=/bin/bash",
		"PATH=" + m.tools + ":" + filepath.Join(m.root, "snap/bin"),
		"BASH_ENV=" + filepath.Join(m.root, "keeps-home"),
		"TMPDIR=" + filepath.Join(m.root, "no-such-folder"),
		"ROOT=" + m.root, "PROJECT=" + project,
	}, m.env...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func (m *machine) runInsteadOfInstalling(
	t *testing.T, options, commands string,
) string {
	t.Helper()

	installer, err := os.ReadFile("../install.sh")
	require.NoError(t, err)
	prepares, isCut := strings.CutSuffix(string(installer), "main </dev/null\n")
	require.True(t, isCut)
	m.env = append(m.env, "BASH_ENV=")
	output, err := m.run("set -- " + options + "\n" + prepares + commands)
	require.NoError(t, err, output)
	return output
}

func (m *machine) openAShell(t *testing.T, option, command string) string {
	t.Helper()

	shell := exec.Command("bash")
	shell.Args = append(shell.Args, option, command)
	shell.Env = []string{"HOME=" + m.home, "PATH=" + m.tools}
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	output, err := shell.Output()
	require.NoError(t, err, shell)
	return string(output)
}

func (m *machine) read(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(m.root, name))
	require.NoError(t, err)
	return string(content)
}

func (m *machine) list(t *testing.T, name string) []string {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(m.root, name))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func (m *machine) move(t *testing.T, names moves) {
	t.Helper()

	for from, to := range names {
		require.NoError(t, os.Rename(
			filepath.Join(m.root, from), filepath.Join(m.root, to),
		))
	}
}

func (m *machine) leaveToSomebodyElse(t *testing.T, folders ...string) {
	t.Helper()

	for _, folder := range folders {
		require.NoError(t, os.MkdirAll(folder, 0o750))
	}
	m.env = append(m.env,
		"BASH_ENV="+filepath.Join(m.root, "several-owners"),
		"THEIRS="+strings.Join(folders, ":"),
	)
}

func intoAPackage(tool string) moves {
	return moves{
		"tools/" + tool: tool + ".deb", "as-root": "tools/sudo",
		"package-manager": "tools/apt-get",
	}
}

func (m *machine) writeClone(t *testing.T, gomod string) {
	t.Helper()

	project := filepath.Join(m.home, clonedTo)
	require.NoError(t, os.MkdirAll(filepath.Join(project, "cmd/hive"), 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(project, "go.mod"), []byte(gomod), 0o600,
	))
}

func (m *machine) assertUpdatedTheClone(t *testing.T) {
	t.Helper()

	calls := m.read(t, "git-calls")
	assert.Contains(t, calls, " pull --ff-only ")
	assert.NotContains(t, calls, "clone ")
}

func (m *machine) assertNoLeftovers(t *testing.T) {
	t.Helper()

	left, err := filepath.Glob(filepath.Join(m.root, "*/*cache/hive-build.*"))
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestInstallerMakesHiveRunnableByItsBareName(t *testing.T) {
	m := newMachine(t)

	for range 2 {
		output, err := m.run(fromAClone)
		require.NoError(t, err, output)
	}

	for _, option := range []string{"-ic", "-lc"} {
		assert.Equal(t, "installed\n", m.openAShell(t, option, "hive"), option)
	}
	assert.Equal(t, 1, strings.Count(
		m.read(t, "my home/.bashrc"), "export PATH=",
	))
}

func TestInstallerKeepsTheLoginFileInEffect(t *testing.T) {
	for _, existing := range []string{
		".profile", ".bash_login .profile",
		".bash_profile .bash_login .profile",
	} {
		t.Run(existing, func(t *testing.T) {
			m := newMachine(t)
			for name := range strings.FieldsSeq(existing) {
				require.NoError(t, os.WriteFile(
					filepath.Join(m.home, name),
					[]byte("export READ="+name+"\n"), 0o600,
				))
			}

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			first, _, _ := strings.Cut(existing, " ")
			said := m.openAShell(t, "-lc", `echo "$READ"; hive`)
			assert.Equal(t, first+"\ninstalled\n", said)
		})
	}
}

func TestInstallerBuildsTheCloneItIsIn(t *testing.T) {
	for name, command := range map[string]string{
		"started from outside": "bash clone/install.sh",
		"piped into bash":      "cd clone; exec bash -s < <(cat install.sh)",
		"started as a copy": "cp clone/install.sh .; cd clone\n" +
			`exec bash "$OLDPWD/install.sh"`,
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "CDPATH=.")
			project, err := filepath.Abs("..")
			require.NoError(t, err)
			clone := filepath.Join(m.other, "clone")
			require.NoError(t, os.Symlink(project, clone))

			output, err := m.run(command)

			require.NoError(t, err, output)
			assert.Contains(t,
				m.read(t, "go-calls"), "in "+clone+": build -buildvcs=false ",
			)
			assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerClonesWhereItCannotOpenTheCloneItIsIn(t *testing.T) {
	skipAsRoot(t)
	m := newMachine(t)

	output, err := m.run(`mkdir -p private/clone; cd private/clone
cp "$PROJECT/install.sh" "$PROJECT/go.mod" .
chmod 0 ..; bash ./install.sh; status=$?
chmod 700 ..; exit $status`)

	require.NoError(t, err, output)
	assert.Contains(t,
		m.read(t, "go-calls"), "in "+filepath.Join(m.home, clonedTo)+":",
	)
}

func TestInstallerClonesTheProjectOnce(t *testing.T) {
	m := newMachine(t)

	output, err := m.run(fromAPipe)
	require.NoError(t, err, output)
	assert.Contains(t, m.read(t, "git-calls"), repository)
	assert.Contains(t,
		m.read(t, "go-calls"), "in "+filepath.Join(m.home, clonedTo)+":",
	)

	require.NoError(t, os.Remove(filepath.Join(m.root, "git-calls")))
	output, err = m.run(fromAPipe)
	require.NoError(t, err, output)
	m.assertUpdatedTheClone(t)

	output, err = m.run("export PULL_EXITS_WITH=1; " + fromAPipe)
	require.NoError(t, err, output)
	assert.Contains(t, output, "pull failed; using existing clone")
}

func TestInstallerStartsOverAfterAnInterruptedClone(t *testing.T) {
	m := newMachine(t)
	output, err := m.run("export INTERRUPTED=yes; " + fromAPipe)
	require.Error(t, err, output)

	output, err = m.run(fromAPipe)

	require.NoError(t, err, output)
	assert.Contains(t, m.read(t, "git-calls"), " sparse-checkout set ")
}

func TestInstallerRefusesARepositoryWithoutTheProject(t *testing.T) {
	m := newMachine(t)
	m.env = append(m.env, "CLONED=something-else")

	output, err := m.run(fromAPipe)

	require.Error(t, err)
	assert.Contains(t, output,
		repository+" has no PROJECTS/advanced/honeypot-network\n",
	)
	assert.Contains(t, output, "install failed")
	assert.NoDirExists(t, filepath.Join(m.home, ".cache/hive-src"))
}

func TestInstallerClonesTheFilesWithTheirOwnLineEnds(t *testing.T) {
	for _, git := range []string{
		"NO_SPARSE_CLONES=", "NO_SPARSE_CLONES=yes",
		"SPARSE_CHECKOUT_EXITS_WITH=1",
	} {
		t.Run(git, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, git)

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.NotContains(t,
				m.read(t, filepath.Join("my home", clonedTo, "go.mod")), "\r",
			)
		})
	}
}

func TestInstallerUpdatesACloneWithTheLineEndsOfWindows(t *testing.T) {
	m := newMachine(t)
	m.writeClone(t, "module github.com/CarterPerez-dev/hive\r\n")

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	m.assertUpdatedTheClone(t)
}

func TestInstallerKeepsACloneThatItReplaces(t *testing.T) {
	const mine = "module my-hive\n"
	m := newMachine(t)
	m.writeClone(t, mine)
	clone := filepath.Join(m.home, ".cache/hive-src")
	gomod := filepath.Join("my home", clonedTo, "go.mod")

	output, err := m.run("export INTERRUPTED=yes; " + fromAPipe)

	require.Error(t, err, output)
	assert.Equal(t, mine, m.read(t, gomod))

	output, err = m.run(fromAPipe)

	require.NoError(t, err, output)
	kept, err := filepath.Glob(clone + ".[0-9]*")
	require.NoError(t, err)
	require.Len(t, kept, 1)
	assert.Regexp(t, `\.\d{8}-\d{6}$`, kept[0], "one a second, not one a day")
	assert.Contains(t, output, "  ! "+clone+" is incomplete or was changed. "+
		"It is kept as "+kept[0]+", and a new clone takes its place\n")
	content, err := os.ReadFile(filepath.Join(
		kept[0], strings.TrimPrefix(clonedTo, ".cache/hive-src"), "go.mod",
	))
	require.NoError(t, err)
	assert.Equal(t, mine, string(content))
}

func TestInstallerGetsGitFromThePackageManagerOfTheSystem(t *testing.T) {
	const wanted = " git ca-certificates\n"

	for manager, tt := range map[string]struct{ asRoot, calls string }{
		"apt-get": {
			"sudo", "apt-get update -y\n" +
				"apt-get install -y --no-install-recommends" + wanted,
		},
		"dnf":    {"sudo", "dnf install -y" + wanted},
		"zypper": {"sudo", "zypper install -y" + wanted},
		"apk":    {"doas", "apk add" + wanted},
		"brew":   {"sudo", "brew install" + wanted},
	} {
		t.Run(manager, func(t *testing.T) {
			m := newMachine(t)
			m.move(t, moves{
				"tools/git": "git.deb", "package-manager": "tools/" + manager,
				"as-root": "tools/" + tt.asRoot,
			})

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.Contains(t, output, "  ! git missing, installing it\n")
			assert.Equal(t, tt.calls, m.read(t, "packages"))
			assert.Contains(t, m.read(t, "git-calls"), "clone ")
		})
	}

	t.Run("one that it does not know", func(t *testing.T) {
		m := newMachine(t)
		m.move(t, moves{"tools/git": "git.deb"})

		output, err := m.run(fromAPipe)

		require.Error(t, err)
		assert.Contains(t, output, "  x no known package manager. "+
			"Install manually: git ca-certificates\nx install failed\n",
		)
	})
}

func TestInstallerInstallsPackagesOnASystemWithProblems(t *testing.T) {
	for problem, message := range map[string]string{
		"UPDATE_EXITS_WITH=100":  "  ! apt update had errors; continuing\n",
		"INSTALL_EXITS_WITH=100": "  ! git missing, installing it\n",
	} {
		t.Run(problem, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, problem)
			m.move(t, intoAPackage("git"))

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.Contains(t, output, message)
		})
	}
}

func TestInstallerUpdatesAnArchOnlyIfItHasNoPackageLists(t *testing.T) {
	const advice = "  ! if the package lists are too old, " +
		"update your system first: sudo pacman -Syu\nfailed\n"

	for name, tt := range map[string]struct{ lists, env, call, message string }{
		"a container without them": {"false", "", "-Syu", ""},
		"a system that has them":   {"true", "", "-S", ""},
		"lists that are too old": {
			"true", "PACKAGES_ARE_GONE=yes", "-S", advice,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, tt.env)
			m.move(t, moves{
				"package-manager": "tools/pacman", "as-root": "tools/sudo",
			})

			output := m.runInsteadOfInstalling(t, "",
				"compgen() { "+tt.lists+"; }\npkg_install git || echo failed",
			)

			assert.Equal(t,
				"pacman "+tt.call+" --needed --noconfirm git\n",
				m.read(t, "packages"),
			)
			assert.Equal(t, "Reading package lists...\n"+tt.message, output)
		})
	}
}

func TestInstallerSaysWhichToolsItCannotInstall(t *testing.T) {
	for tool, message := range map[string]string{
		"git":  "could not install git; install it then re-run",
		"tar":  "could not install tar and gzip; install them then re-run",
		"gzip": "could not install tar and gzip; install them then re-run",
		"curl": "need curl or wget",
	} {
		t.Run(tool, func(t *testing.T) {
			m := newMachine(t)
			m.env = []string{"GO_VERSION="}
			m.move(t, moves{
				"tools/" + tool: tool, "package-manager": "tools/dnf",
			})

			output, err := m.run(fromAPipe)

			require.Error(t, err)
			assert.Contains(t, output, "  x "+message+"\nx install failed\n")
			assert.NotContains(t, output, "downloading")
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerBringsGoWithTheToolsThatAreThere(t *testing.T) {
	for name, tt := range map[string]struct {
		env   string
		moves moves
	}{
		"a curl that may not open files itself":        {"IS_A_SNAP=yes", nil},
		"a curl that ends each answer with a new line": {"WRITE_OUT=\n", nil},
		"wget instead of curl": {
			"", moves{"tools/curl": "curl", "wget": "tools/wget"},
		},
		"shasum instead of sha256sum": {"", moves{
			"tools/sha256sum": "sha256sum", "shasum": "tools/shasum",
		}},
		"curl in a package next to a broken one": {
			"INSTALL_EXITS_WITH=100", intoAPackage("curl"),
		},
		"tar in a package next to a broken one": {
			"INSTALL_EXITS_WITH=100", intoAPackage("tar"),
		},
		"gzip in a package next to a broken one": {
			"INSTALL_EXITS_WITH=100", intoAPackage("gzip"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.env = []string{"GO_VERSION=", tt.env}
			m.move(t, tt.moves)

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.Contains(t, m.read(t, "go-calls"), "go1.99.0 in ")
		})
	}
}

func TestInstallerBringsGoForTheBuildOnly(t *testing.T) {
	for instead, env := range map[string]string{
		"of none":                  "GO_VERSION=",
		"of an old one":            "GO_VERSION=1.20.14",
		"of a very old one":        "GO_VERSION=1.9.7",
		"of one that cannot build": "CANNOT_BUILD=1.26.0",
	} {
		t.Run("instead "+instead, func(t *testing.T) {
			m := newMachine(t)
			m.env = []string{
				"GO_VERSION=1.26.0", env,
				"GOMODCACHE=" + filepath.Join(m.home, "modules"),
			}

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.Contains(t, m.read(t, "go-calls"), "go1.99.0 in ")
			assert.NotContains(t, output, "dev commands",
				"the recipes need the Go that is deleted",
			)
			assert.Equal(t,
				[]string{".bashrc", ".cache", ".local", ".profile"},
				m.list(t, "my home"),
			)
			assert.Equal(t, []string{"hive-src"}, m.list(t, "my home/.cache"))
		})
	}
}

func TestInstallerGivesUpWhenItsOwnGoCannotBuildEither(t *testing.T) {
	m := newMachine(t)
	m.env = []string{"GO_VERSION=1.26.0", "CANNOT_BUILD=1.26.0 1.99.0"}

	output, err := m.run(fromAPipe)

	require.Error(t, err)
	assert.Contains(t, output, "  ! the build with your Go failed; "+
		"trying again with one for this build only\n",
	)
	assert.Contains(t, output, "  x the build failed\nx install failed\n")
	assert.NoDirExists(t, filepath.Join(m.home, ".local"))
	m.assertNoLeftovers(t)
}

func TestInstallerKnowsTheSystemItRunsOn(t *testing.T) {
	anotherUname := moves{"uname": "tools/uname"}

	for system, expected := range map[string]string{
		"Linux x86_64": "linux-amd64", "Linux aarch64": "linux-arm64",
		"Darwin x86_64": "darwin-amd64", "Darwin arm64": "darwin-arm64",
	} {
		t.Run(system, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "SYSTEM="+system)
			m.move(t, anotherUname)

			output := m.runInsteadOfInstalling(t, "", `echo "$OS-$ARCH"`)

			assert.Equal(t, expected+"\n", output)
		})
	}

	for system, message := range map[string]string{
		"FreeBSD amd64":      "unsupported OS: FreeBSD",
		"Linux riscv64":      "unsupported arch: riscv64",
		"MINGW64_NT x86_64":  "Windows unsupported. Use WSL.",
		"CYGWIN_NT-10 amd64": "Windows unsupported. Use WSL.",
	} {
		t.Run(system, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "SYSTEM="+system)
			m.move(t, anotherUname)

			output, err := m.run(fromAPipe)

			require.Error(t, err)
			assert.Contains(t, output, "  x "+message+"\nx install failed\n")
			assert.Empty(t, m.list(t, "my home"))
		})
	}
}

func TestInstallerBuildsDespiteTheGoSettingsOfTheUser(t *testing.T) {
	for _, setting := range []string{
		"GOROOT=broken", "GOTOOLCHAIN=broken", "GO111MODULE=broken",
		"GOWORK=broken", "GOFLAGS=-mod=vendor", "GOEXPERIMENT=broken",
		"GOTMPDIR=broken", "GOOS=windows", "GOARCH=arm64",
		"GOAMD64=broken", "GOARM64=broken",
	} {
		for mine, builder := range map[string]string{
			"1.26.0": "go1.26.0", "1.20.14": "go1.99.0",
		} {
			t.Run(setting+" with "+mine, func(t *testing.T) {
				m := newMachine(t)
				m.env = []string{"GO_VERSION=" + mine, setting}

				output, err := m.run(fromAPipe)

				require.NoError(t, err, output)
				assert.Contains(t, m.read(t, "go-calls"), builder+" in ")
			})
		}
	}
}

func TestInstallerDoesNotBuildWithAGoThatIsTooOld(t *testing.T) {
	for problem, message := range map[string]string{
		"OFFLINE=yes": "cannot reach go.dev",
		"DAMAGED=yes": "does not match its checksum",
	} {
		t.Run(problem, func(t *testing.T) {
			m := newMachine(t)
			m.env = []string{"GO_VERSION=1.20.14", problem}

			output, err := m.run(fromAClone)

			require.Error(t, err)
			assert.Contains(t, output, "go 1.20.14 is older than 1.21")
			assert.Contains(t, output, message)
			assert.Contains(t, output, "install failed")
			assert.NoFileExists(t, filepath.Join(m.root, "go-calls"))
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerKeepsAHiveThatWorksWhenTheNewOneIsOfNoUse(t *testing.T) {
	for problem, message := range map[string]string{
		"HIVE_ENDS_WITH='exit 126'":   "the new hive does not start, so it was not ",
		"COPY_ENDS_WITH='exit 1'":     "/.local/bin; choose another directory",
		"HIVE_ENDS_WITH='kill $PPID'": "install failed",
		"COPY_ENDS_WITH='kill $PPID'": "install failed",
	} {
		t.Run(problem, func(t *testing.T) {
			m := newMachine(t)
			output, err := m.run(fromAPipe)
			require.NoError(t, err, output)

			output, err = m.run("export " + problem + "; " + fromAPipe)

			require.Error(t, err)
			assert.Contains(t, output, message)
			assert.Equal(t, []string{"hive"}, m.list(t, "my home/.local/bin"))
			output, err = m.run("~/.local/bin/hive")
			require.NoError(t, err)
			assert.Equal(t, "installed\n", output)
		})
	}
}

func TestInstallerStopsWhenAToolTakesTheCtrlCForItself(t *testing.T) {
	letProgramsReceiveSignals(t)

	for moment, tt := range map[string]struct {
		moves  moves
		tooFar string
	}{
		"while git is installed": {intoAPackage("git"), "git-calls"},
		"while hive is built":    {nil, "my home/.local"},
	} {
		t.Run(moment, func(t *testing.T) {
			m := newMachine(t)
			m.move(t, tt.moves)

			output, err := m.run("export CTRL_C=yes; " + fromAPipe)

			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, output)
			assert.Equal(t, statusOf["INT"], exit.ExitCode())
			assert.NoFileExists(t, filepath.Join(m.root, tt.tooFar))
			assert.NoDirExists(t, filepath.Join(m.root, tt.tooFar))
			m.assertNoLeftovers(t)
		})
	}
}

func letProgramsReceiveSignals(t *testing.T) {
	t.Helper()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(signals) })
}

func TestInstallerCleansUpEvenWhenItIsStoppedTwice(t *testing.T) {
	m := newMachine(t)
	require.NoError(t, os.Rename(
		filepath.Join(m.root, "stopped-rm"), filepath.Join(m.tools, "rm"),
	))

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	m.assertNoLeftovers(t)
}

func TestInstallerCleansUpWhenTheSameSignalComesTwiceInARow(t *testing.T) {
	letProgramsReceiveSignals(t)

	for name, status := range statusOf {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			signals := filepath.Join(m.root, "two-signals")
			m.env = append(m.env, "SIGNAL="+name, "BASH_ENV="+signals)

			output, err := m.run(fromAPipe)

			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, output)
			assert.Equal(t, status, exit.ExitCode())
			assert.Contains(t, output, "install failed")
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerUsesAnotherDirectory(t *testing.T) {
	for options, dir := range map[string]string{
		`--prefix tools`:        "other/tools",
		`"--prefix=my tools"`:   "other/my tools",
		`--prefix=~`:            "my home",
		`--prefix=~/tools`:      "my home/tools",
		`--prefix "~/my tools"`: "my home/my tools",
	} {
		t.Run(options, func(t *testing.T) {
			m := newMachine(t)

			output, err := m.run(fromAPipe + options)

			require.NoError(t, err, output)
			dir := filepath.Join(m.root, dir)
			assert.FileExists(t, filepath.Join(dir, "hive"))
			assert.Contains(t,
				m.read(t, "my home/.bashrc"), `export PATH="`+dir+`:$PATH"`,
			)
		})
	}

	t.Run("--prefix /", func(t *testing.T) {
		m := newMachine(t)

		output := m.runInsteadOfInstalling(
			t, "--prefix /", `echo "$INSTALL_DIR"`,
		)

		assert.Equal(t, "/\n", output)
	})
}

func TestInstallerLeavesTheStartupFilesAloneWhenThePATHIsRight(t *testing.T) {
	m := newMachine(t)
	m.env = append(m.env, "PATH="+m.tools+":"+filepath.Join(m.other, "tools"))

	output, err := m.run(fromAPipe + "--prefix tools/")

	require.NoError(t, err, output)
	assert.FileExists(t, filepath.Join(m.other, "tools/hive"))
	assert.NoFileExists(t, filepath.Join(m.home, ".bashrc"))
	assert.NotContains(t, output, "  ! ")
}

func TestInstallerNamesADirectoryItCannotWriteTo(t *testing.T) {
	m := newMachine(t)
	file := filepath.Join(m.other, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	output, err := m.run(fromAPipe + "--prefix file")

	require.Error(t, err)
	assert.Contains(t, output, "cannot write to "+file+"; choose another")
	assert.Contains(t, output, "install failed")
	assert.Empty(t, m.list(t, "my home"))
}

func TestInstallerSaysAtOnceWhoCanWriteToADirectory(t *testing.T) {
	const advice = " belongs to %s; run this %s or choose another directory " +
		"with --prefix"
	const nobody = " belongs to somebody without a name on this system; " +
		"choose another directory with --prefix"

	for name, tt := range map[string]struct{ owner, asRoot, env, message string }{
		"root, with sudo": {
			"root", "sudo", "", fmt.Sprintf(advice, "root", "with sudo"),
		},
		"root, with doas": {
			"root", "doas", "", fmt.Sprintf(advice, "root", "with doas"),
		},
		"root, without either": {
			"root", "", "", fmt.Sprintf(advice, "root", "as root"),
		},
		"another user, with sudo": {
			"deploy", "sudo", "",
			fmt.Sprintf(advice, "deploy", "with sudo -u deploy"),
		},
		"another user, without sudo": {
			"deploy", "", "", fmt.Sprintf(advice, "deploy", "as deploy"),
		},
		"another user, through sudo": {
			"deploy", "", "ID=0 SUDO_USER=newcomer",
			fmt.Sprintf(advice, "deploy", "with sudo -u deploy"),
		},
		"another user, through doas": {
			"deploy", "", "ID=0 DOAS_USER=newcomer",
			fmt.Sprintf(advice, "deploy", "with doas -u deploy"),
		},
		"somebody without a name": {"UNKNOWN", "sudo", "", nobody},
		"somebody without a name, through sudo": {
			"UNKNOWN", "sudo", "ID=0 SUDO_USER=newcomer", nobody,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			theirs := filepath.Join(m.other, "theirs")
			m.leaveToSomebodyElse(t, theirs)
			m.env = append(m.env, "OWNER="+tt.owner)
			m.env = append(m.env, strings.Fields(tt.env)...)
			if tt.asRoot != "" {
				m.move(t, moves{"as-root": "tools/" + tt.asRoot})
			}

			output, err := m.run(fromAPipe + "--prefix theirs/new")

			require.Error(t, err)
			assert.Contains(t, output,
				"  x "+theirs+"/new"+tt.message+"\nx install failed\n",
			)
			assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
			assert.Empty(t, m.list(t, "my home"))
		})
	}
}

func TestInstallerSaysWhichFoldersOfTheHomeItNeedsBack(t *testing.T) {
	for name, tt := range map[string]struct {
		command, owner, whose, asRoot, theirs, needed string
	}{
		"one for the program": {
			fromAPipe, "root", "root", "sudo", ".local", ".local",
		},
		"one for the build": {
			fromAClone, "root", "root", "sudo", ".cache", ".cache",
		},
		"two in one line": {
			fromAPipe, "root", "root", "doas",
			".cache/hive-src .local", ".local .cache/hive-src",
		},
		"one with others in it": {
			fromAPipe, "root", "root", "sudo",
			".local .local/bin .cache .cache/hive-src", ".local .cache",
		},
		"one inside of the clone, where git writes": {
			fromAPipe, "root", "somebody else", "sudo",
			".cache/hive-src/.git/objects/.theirs", ".cache/hive-src",
		},
		"one of somebody without a name": {
			fromAPipe, "UNKNOWN", "somebody else", "sudo", ".local", ".local",
		},
		"one that nobody here can give back": {
			fromAPipe, "root", "root", "as root:", ".local", ".local",
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			var theirs []string
			for folder := range strings.FieldsSeq(tt.theirs) {
				theirs = append(theirs, filepath.Join(m.home, folder))
			}
			m.leaveToSomebodyElse(t, theirs...)
			m.env = append(m.env, "OWNER="+tt.owner)
			if tt.asRoot != "as root:" {
				m.move(t, moves{"as-root": "tools/" + tt.asRoot})
			}

			output, err := m.run(tt.command)

			require.Error(t, err)
			said := "  x parts of your home belong to " + tt.whose +
				". Run this installer again after:  " + tt.asRoot + " "
			assert.Contains(t, output, said)
			assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))

			_, command, _ := strings.Cut(output, said)
			command, _, _ = strings.Cut(command, "\n")
			given, err := m.run(command)
			require.NoError(t, err, given)
			expected := "-R\nowner\n"
			for folder := range strings.FieldsSeq(tt.needed) {
				expected += filepath.Join(m.home, folder) + "\n"
			}
			assert.Equal(t, expected, given)
		})
	}
}

func TestInstallerIsNotStoppedByFoldersThatItCanDoWithout(t *testing.T) {
	for name, tt := range map[string]struct {
		folder, command string
		isShared        bool
	}{
		"its own clone, started in another one": {
			".cache/hive-src", fromAClone, false,
		},
		"what the containers of root leave in the clone": {
			clonedTo + "/tmp", fromAPipe, false,
		},
		"a neighbor in the cache": {".cache/other", fromAPipe, false},
		"one that others share":   {".cache", fromAPipe, true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.writeClone(t, "module github.com/CarterPerez-dev/hive\n")
			git := filepath.Join(m.home, ".cache/hive-src/.git")
			require.NoError(t, os.Mkdir(git, 0o750))
			require.NoError(t, os.WriteFile(
				filepath.Join(git, "read-only"), nil, 0o400,
			))
			require.NoError(t, os.Symlink(
				ofSomebodyElse, filepath.Join(git, "link"),
			))
			folder := filepath.Join(m.home, tt.folder)
			m.leaveToSomebodyElse(t, folder)
			if tt.isShared {
				m.env = append(m.env, "THEIRS=", "SHARED="+folder)
			}

			output, err := m.run(tt.command)

			require.NoError(t, err, output)
		})
	}

	t.Run("a link, which chown would not follow", func(t *testing.T) {
		m := newMachine(t)
		link := filepath.Join(m.home, ".local")
		require.NoError(t, os.Symlink(m.other, link))
		m.leaveToSomebodyElse(t, link)

		output, err := m.run(fromAPipe)

		require.Error(t, err)
		assert.Contains(t, output, fmt.Sprintf(cannotInstall, link+"/bin"))
	})

	t.Run("the whole home, as root has another one", func(t *testing.T) {
		m := newMachine(t)
		m.leaveToSomebodyElse(t, m.home)

		output, err := m.run(fromAPipe)

		require.Error(t, err)
		assert.Contains(t, output,
			fmt.Sprintf(cannotInstall, m.home+"/.local/bin"),
		)
	})
}

func TestInstallerPutsNothingIntoAFolderWithTheNameOfTheProgram(t *testing.T) {
	m := newMachine(t)
	folder := filepath.Join(m.other, "hive")
	require.NoError(t, os.Mkdir(folder, 0o750))

	output, err := m.run(fromAPipe + `--prefix "$PWD"`)

	require.Error(t, err)
	assert.Contains(t, output, folder+" is a folder; choose another directory")
	assert.Empty(t, m.list(t, "other/hive"))
	assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
}

func TestInstallerDoesNothingWithAnOptionItCannotUse(t *testing.T) {
	for options, message := range map[string]string{
		`--prefix`:         "--prefix needs a directory",
		`--prefix ""`:      "--prefix needs a directory",
		`--prefix=`:        "--prefix needs a directory",
		`--no-such-option`: "unknown option: --no-such-option",
		`--help`:           "--prefix DIR",
	} {
		t.Run(options, func(t *testing.T) {
			m := newMachine(t)

			output, err := m.run(fromAPipe + options)

			assert.Equal(t, options == "--help", err == nil, output)
			assert.Contains(t, output, message)
			assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
			for _, dir := range []string{m.home, m.other} {
				entries, err := os.ReadDir(dir)
				require.NoError(t, err)
				assert.Empty(t, entries)
			}
		})
	}
}

func TestInstallerWritesToTheFileThatTheShellReads(t *testing.T) {
	for env, tt := range map[string]struct{ file, line string }{
		"SHELL=/bin/zsh": {"my home/.zshrc", exportLine},
		"SHELL=/bin/zsh ZDOTDIR=$ROOT/other": {
			"other/.zshrc", exportLine,
		},
		"SHELL=/bin/fish": {
			"my home/.config/fish/conf.d/hive.fish", fishLine,
		},
		"SHELL=/bin/fish XDG_CONFIG_HOME=$ROOT/other": {
			"other/fish/conf.d/hive.fish", fishLine,
		},
	} {
		t.Run(env, func(t *testing.T) {
			m := newMachine(t)
			m.env = []string{"GO_VERSION="}

			output, err := m.run("export " + env + "\n" + fromAPipe)

			require.NoError(t, err, output)
			bin := filepath.Join(m.home, ".local/bin")
			assert.Contains(t,
				m.read(t, tt.file), fmt.Sprintf(tt.line, bin)+"\n",
			)
		})
	}
}

func TestInstallerAsksZshForAFolderThatItDoesNotExport(t *testing.T) {
	for name, tt := range map[string]struct{ zshenv, folder string }{
		"a fixed one": {"ZDOTDIR=$ROOT/other", "other"},
		"one in the folder for settings": {
			"ZDOTDIR=${XDG_CONFIG_HOME:-$HOME/.config}/zsh", "my home/.config/zsh",
		},
		"the home, because no folder for settings is set": {
			"ZDOTDIR=${XDG_CONFIG_HOME:+$XDG_CONFIG_HOME/zsh}", "my home",
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			folder := filepath.Join(m.root, tt.folder)
			require.NoError(t, os.MkdirAll(folder, 0o750))
			m.move(t, moves{"zsh": "tools/zsh"})
			m.env = []string{"GO_VERSION="}
			m.env = append(m.env, "SHELL=/bin/zsh", "ZSHENV="+tt.zshenv)

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			assert.Contains(t,
				m.read(t, filepath.Join(tt.folder, ".zshrc")), "export PATH=",
			)
		})
	}
}

func TestInstallerLeavesALoginAloneThatReadsBashrc(t *testing.T) {
	const mine = "[ ! -f ~/.bashrc ] || . ~/.bashrc\n"
	m := newMachine(t)
	profile := filepath.Join(m.home, ".profile")
	require.NoError(t, os.WriteFile(profile, []byte(mine), 0o600))

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	assert.Equal(t, mine, m.read(t, "my home/.profile"))
}

func TestInstallerLeavesTheSettingsOfOtherShellsToTheirUser(t *testing.T) {
	m := newMachine(t)
	m.env = append(m.env, "SHELL=/usr/bin/tcsh")

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	assert.Contains(t, output,
		"  ! add "+filepath.Join(m.home, ".local/bin")+" to the front of "+
			"the PATH in the settings of tcsh yourself\n",
	)
	assert.NotContains(t, output, "export PATH=")
	assert.Equal(t,
		[]string{".cache", ".config", ".local", "go"}, m.list(t, "my home"),
	)
}

func TestInstallerSaysWhatIsLeftToDoWhenAFileCannotBeWritten(t *testing.T) {
	const (
		newTerminal = "add that line and open a new one"
		newLogin    = "add that line and log in again"
	)

	for shell, tt := range map[string]struct{ file, line, hint string }{
		"bash": {".bashrc", exportLine, newTerminal},
		"sh":   {".profile", exportLine, newLogin},
		"ash":  {".profile", exportLine, newLogin},
		"dash": {".profile", exportLine, newLogin},
		"mksh": {".profile", exportLine, newLogin},
		"fish": {".config/fish/conf.d/hive.fish", fishLine, newTerminal},
	} {
		t.Run(shell, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "SHELL=/bin/"+shell)
			file := filepath.Join(m.home, tt.file)
			require.NoError(t, os.MkdirAll(file, 0o750))

			output, err := m.run(fromAPipe)

			require.NoError(t, err, output)
			line := fmt.Sprintf(tt.line, filepath.Join(m.home, ".local/bin"))
			assert.Contains(t, output, fmt.Sprintf(cannotWrite, file, line))
			assert.Contains(t, output, "yet; "+tt.hint+", or run:")
		})
	}
}

func TestInstallerUsesAnotherCacheFolder(t *testing.T) {
	m := newMachine(t)
	m.env = append(m.env, "XDG_CACHE_HOME=my cache")

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	clone := filepath.Join(m.other, "my cache/hive-src")
	assert.Contains(t, m.read(t, "go-calls"), "in "+clone+"/")
	m.assertNoLeftovers(t)
}

func TestInstallerNamesACacheFolderItCannotWriteTo(t *testing.T) {
	m := newMachine(t)
	cache := filepath.Join(m.home, ".cache")
	require.NoError(t, os.WriteFile(cache, nil, 0o600))

	output, err := m.run(fromAPipe)

	require.Error(t, err)
	assert.Contains(t, output,
		"cannot write to "+cache+"; give the folder back to your user",
	)
	assert.Contains(t, output, "install failed")
	assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
}

func TestInstallerSaysWhichHiveATerminalRuns(t *testing.T) {
	m := newMachine(t)
	another := filepath.Join(m.tools, "hive")
	require.NoError(t, os.Rename(
		filepath.Join(m.root, "another-hive"), another,
	))
	bin := filepath.Join(m.home, ".local/bin")
	installed := filepath.Join(bin, "hive")

	output, err := m.run(fromAPipe)

	require.NoError(t, err, output)
	assert.NotContains(t, output, "existing install")
	assert.Contains(t, output,
		"typing hive in this terminal still runs "+another+
			"; open a new one, and delete that file if it runs there too, "+
			"or run:",
	)
	assert.Contains(t, output, fmt.Sprintf(exportLine, bin))
	assert.Equal(t, "installed\n", m.openAShell(t, "-ic", "hive"))

	m.env = append(m.env, "PATH="+m.tools+":"+bin)
	output, err = m.run(fromAPipe)

	require.NoError(t, err, output)
	assert.Contains(t, output, "existing install at "+installed+", updating")
	assert.Contains(t, output, "hive -> "+installed+"\n")
	assert.Contains(t, output, another+" comes first on your PATH")
	assert.NotContains(t, output, "export PATH=")
}

func TestInstallerSaysWhoFindsHiveAfterSudo(t *testing.T) {
	const onlyOwner = "  ! hive is installed for owner only; to use it as " +
		"newcomer, run the installer again without %s\n" +
		"  ! if a terminal of owner does not find hive, run:"

	for caller, tt := range map[string]struct{ options, dir, hint string }{
		"SUDO_USER=newcomer": {
			"", "my home/.local/bin", fmt.Sprintf(onlyOwner, "sudo"),
		},
		"DOAS_USER=newcomer": {
			"--prefix=~", "my home", fmt.Sprintf(onlyOwner, "doas"),
		},
		"SUDO_USER=somebody": {
			"--prefix tools", "other/tools",
			"  ! if your terminal does not find hive, run:",
		},
		"SHELL=/bin/tcsh SUDO_USER=somebody": {
			"--prefix tools", "other/tools",
			"  ! if your terminal does not find hive, run:",
		},
		"SUDO_USER=owner": {
			"", "my home/.local/bin",
			"  ! this terminal does not find hive yet; open a new one, or run:",
		},
	} {
		t.Run(caller+" "+tt.options, func(t *testing.T) {
			m := newMachine(t)

			output, err := m.run(
				"export " + caller + "; " + fromAPipe + tt.options,
			)

			require.NoError(t, err, output)
			line := fmt.Sprintf(exportLine, filepath.Join(m.root, tt.dir))
			assert.Contains(t, output,
				"  hive is ready.\n\n"+tt.hint+"\n\n      "+line+"\n",
			)
		})
	}

	t.Run("next to an older one", func(t *testing.T) {
		m := newMachine(t)
		m.env = append(m.env, "SUDO_USER=newcomer")
		older := filepath.Join(m.tools, "hive")
		require.NoError(t, os.Rename(
			filepath.Join(m.root, "another-hive"), older,
		))

		output, err := m.run(fromAPipe + "--prefix tools")

		require.NoError(t, err, output)
		assert.Contains(t, output, "  ! if your terminal does not find hive "+
			"or still runs "+older+", run:\n",
		)
	})
}

func TestInstallerNamesACopyThatTheCallerKeepsAfterSudo(t *testing.T) {
	const home = "other/newcomer"

	for name, tt := range map[string]struct {
		env, options, copyIn string
		isNamed              bool
	}{
		"where hive goes by default": {
			"ID=0 SUDO_USER=newcomer", "--prefix tools", ".local/bin", true,
		},
		"where other tools go by default": {
			"ID=0 DOAS_USER=newcomer", "--prefix tools", ".hive/bin", true,
		},
		"in a folder that nobody looks at": {
			"ID=0 SUDO_USER=newcomer", "--prefix tools", "bin", false,
		},
		"that is the new one": {
			"ID=0 SUDO_USER=newcomer", "--prefix newcomer/.local/bin",
			".local/bin", false,
		},
		"of somebody whom the system does not know": {
			"ID=0 SUDO_USER=stranger", "--prefix tools", ".local/bin", false,
		},
		"next to one for root only": {
			"ID=0 SUDO_USER=newcomer", "", ".local/bin", false,
		},
		"next to one for another user": {
			"ID=1002 SUDO_USER=newcomer", "--prefix tools", ".local/bin", false,
		},
		"without sudo": {"ID=0", "--prefix tools", ".local/bin", false},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			folder := filepath.Join(m.root, home, tt.copyIn)
			require.NoError(t, os.MkdirAll(folder, 0o750))
			m.move(t, moves{
				"another-hive": filepath.Join(home, tt.copyIn, "hive"),
			})

			output, err := m.run(
				"export " + tt.env + "; " + fromAPipe + tt.options,
			)

			require.NoError(t, err, output)
			hint := "  hive is ready.\n\n  ! if your terminal still runs " +
				filepath.Join(folder, "hive") + ", delete that file\n"
			assert.Equal(t, tt.isNamed, strings.Contains(output, hint), output)
			assert.Equal(t, tt.isNamed, strings.Contains(output, "delete that"))
		})
	}
}

func TestInstallerAsksToBeRunByTheOwnerOfTheFolder(t *testing.T) {
	const keptHome, intoOwn = "HOME=" + ofSomebodyElse, "--prefix=~"
	const newFolder = ofSomebodyElse + "/new"
	const intoIt = "--prefix " + newFolder
	const without = "run this as %s, without %s; " +
		"it asks for the rights of root where it needs them"
	skipAsRoot(t)
	owner := ownerOf(t, ofSomebodyElse)

	for _, tt := range []struct{ env, options, message string }{
		{
			keptHome + " SUDO_USER=newcomer", "",
			fmt.Sprintf(without, "newcomer", "sudo"),
		},
		{
			keptHome + " DOAS_USER=newcomer", "",
			fmt.Sprintf(without, "newcomer", "doas"),
		},
		{
			keptHome + " SUDO_USER=newcomer", intoOwn,
			fmt.Sprintf(without, "newcomer", "sudo"),
		},
		{
			"ID=0 SUDO_USER=" + owner, intoIt,
			fmt.Sprintf(without, owner, "sudo"),
		},
	} {
		t.Run(tt.env+" "+tt.options, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, strings.Fields(tt.env)...)

			output, err := m.run(fromAPipe + tt.options)

			require.Error(t, err)
			assert.Equal(t, "  x "+tt.message+"\nx install failed\n", output)
			assert.NoFileExists(t, filepath.Join(m.root, "git-calls"))
		})
	}

	t.Run("a link to the folder", func(t *testing.T) {
		m := newMachine(t)
		m.env = append(m.env, "ID=0", "SUDO_USER=newcomer")
		link := filepath.Join(m.other, "link")
		require.NoError(t, os.Symlink(ofSomebodyElse, link))

		output, err := m.run(fromAPipe + "--prefix link")

		require.Error(t, err)
		assert.Contains(t, output, link+" belongs to "+owner+"; run this with ")
	})
}

func ownerOf(t *testing.T, path string) string {
	t.Helper()

	info, err := os.Stat(path)
	require.NoError(t, err)
	file, isFile := info.Sys().(*syscall.Stat_t)
	require.True(t, isFile)
	owner, err := user.LookupId(strconv.FormatUint(uint64(file.Uid), 10))
	require.NoError(t, err)
	return owner.Username
}

func TestInstallerAsRootKeepsAFolderOfSomebodyElseOffItsOwnPATH(t *testing.T) {
	m := newMachine(t)
	m.env = append(m.env, "ID=0")
	tools := filepath.Join(m.other, "tools")
	line := fmt.Sprintf(exportLine, tools) + "\n"

	output, err := m.run(fromAPipe + "--prefix tools")

	require.NoError(t, err, output)
	if os.Geteuid() == 0 {
		assert.Contains(t,
			m.read(t, "my home/.bashrc"), line, "root owns all folders above",
		)
		return
	}
	assert.Contains(t, output, "  ! this terminal does not find hive yet; "+
		"add "+tools+" to the PATH of whoever uses it, or run:\n\n      "+line,
	)
	assert.NoFileExists(t, filepath.Join(m.home, ".bashrc"))
	assert.NoFileExists(t, filepath.Join(m.home, ".profile"))

	m.runInsteadOfInstalling(t, "--prefix /opt/tools",
		"others_can_change() { return 1; }\nwire_path",
	)

	assert.Contains(t,
		m.read(t, "my home/.bashrc"), fmt.Sprintf(exportLine, "/opt/tools"),
	)
}

func TestInstallerUsesNoFolderThatSudoKept(t *testing.T) {
	const showFolders = `
echo "$CACHE_DIR"
echo "$CONFIG_DIR"
/usr/bin/env | grep -E "^(HOME|XDG_|ZDOTDIR|GOPATH|GO.*CACHE)" | sort`
	skipAsRoot(t)
	realHome, mine := homeOfWhoeverRunsThis(t), t.TempDir()

	const sudo, doas = "SUDO_USER=newcomer", "DOAS_USER=newcomer"
	for name, tt := range map[string]struct {
		env, home, folder, expectedHome string
		staysInUse                      bool
	}{
		"sudo kept the home": {
			sudo, ofSomebodyElse, ofSomebodyElse, realHome, false,
		},
		"sudo kept a folder that everybody may write to": {
			sudo, mine, "/var/tmp", mine, false,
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
			"ID=0", mine, ofSomebodyElse, mine, false,
		},
		"root has a home of somebody else": {
			"ID=0", ofSomebodyElse, ofSomebodyElse, ofSomebodyElse, false,
		},
		"the folders are mine":      {sudo, mine, mine, mine, true},
		"the folders would be mine": {sudo, mine, mine + "/new", mine, true},
		"there was no sudo": {
			"ID=1000", ofSomebodyElse, ofSomebodyElse, ofSomebodyElse, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "HOME="+tt.home, tt.env)
			expected := []string{
				tt.expectedHome + "/.cache", tt.expectedHome + "/.config",
				"HOME=" + tt.expectedHome,
			}
			if tt.staysInUse {
				expected = []string{
					tt.folder, tt.folder, "GOCACHE=" + tt.folder,
					"GOMODCACHE=" + tt.folder, "GOPATH=" + tt.folder,
					"HOME=" + tt.expectedHome, "XDG_CACHE_HOME=" + tt.folder,
					"XDG_CONFIG_HOME=" + tt.folder, "ZDOTDIR=" + tt.folder,
				}
			}
			for _, variable := range []string{
				"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR",
				"GOPATH", "GOMODCACHE", "GOCACHE",
			} {
				m.env = append(m.env, variable+"="+tt.folder)
			}

			output := m.runInsteadOfInstalling(
				t, "--prefix /new/tools", showFolders,
			)

			shown := strings.Split(strings.TrimSpace(output), "\n")
			assert.Equal(t, expected, shown)
		})
	}
}

func homeOfWhoeverRunsThis(t *testing.T) string {
	t.Helper()

	home, err := exec.Command("bash", "-c", "unset HOME; echo ~").Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(home))
}

func TestInstallerFindsTheHomeWhereNothingNamesIt(t *testing.T) {
	const showFolders = `
echo "$CACHE_DIR"
echo "$INSTALL_DIR"
/usr/bin/env | grep ^HOME=`
	home := homeOfWhoeverRunsThis(t)

	for name, prepare := range map[string]string{
		"not set": "unset HOME", "empty": "export HOME=",
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)

			output := m.runInsteadOfInstalling(t, "; "+prepare, showFolders)

			assert.Equal(t,
				home+"/.cache\n"+home+"/.local/bin\nHOME="+home+"\n", output,
			)
		})
	}
}

func TestInstallerLetsEverybodyRunWhatRootInstallsForThem(t *testing.T) {
	const programMode = 0o755

	for _, tt := range []struct {
		id, dir string
		mode    os.FileMode
	}{
		{"0", "new/bin", 0o755},
		{"0", "my home/new/bin", 0o700},
		{"1000", "new/bin", 0o700},
	} {
		t.Run(tt.id+" into "+tt.dir, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, "ID="+tt.id, "SUDO_USER=newcomer")
			dir := filepath.Join(m.root, tt.dir)

			output, err := m.run(
				"umask 077; " + fromAPipe + "--prefix '" + dir + "'",
			)

			require.NoError(t, err, output)
			for path, mode := range map[string]os.FileMode{
				filepath.Dir(dir):          tt.mode,
				dir:                        tt.mode,
				filepath.Join(dir, "hive"): programMode,
			} {
				info, err := os.Stat(path)
				require.NoError(t, err)
				assert.Equal(t, mode, info.Mode().Perm(), path)
			}
		})
	}
}

func skipAsRoot(t *testing.T) {
	t.Helper()

	if os.Geteuid() == 0 {
		t.Skip("root owns " + ofSomebodyElse)
	}
}

func TestInstallerPrintsCommandsForTheOneWhoTypedSudo(t *testing.T) {
	for caller, asRoot := range map[string]string{
		"SUDO_USER=newcomer": "sudo", "DOAS_USER=newcomer": "doas",
	} {
		t.Run(caller, func(t *testing.T) {
			m := newMachine(t)
			m.env = append(m.env, caller)

			output, err := m.run("export ID=0; " + fromAPipe + "--prefix tools")

			require.NoError(t, err, output)
			assert.Equal(t, 2, strings.Count(
				output, "\n    "+asRoot+" docker compose -f ",
			))
			assert.NotContains(t, output, "\n    docker compose -f ")
			assert.NotContains(t, output, "dev commands")

			for _, command := range []string{
				"export ID=0; " + fromAClone + " --prefix tools",
				"export ID=0 SUDO_USER=owner; " + fromAPipe,
				"export ID=0; unset SUDO_USER DOAS_USER; " + fromAPipe,
				fromAPipe,
			} {
				output, err = m.run(command)

				require.NoError(t, err, output)
				assert.Equal(t, 2, strings.Count(
					output, "\n    docker compose -f ",
				))
				assert.Contains(t, output, "dev commands")
			}

			m.move(t, dockerFromSnap)
			m.move(t, moves{"as-root": "tools/" + asRoot})
			output, err = m.run("export ID=0; " + fromAPipe + "--prefix tools")

			require.NoError(t, err, output)
			assert.Equal(t, 3, strings.Count(output, "\n    "+asRoot+" "))
			home := filepath.Join(m.other, "newcomer")
			require.NoError(t, os.Mkdir(home, 0o750))
			m.env = append(m.env, "HOME="+home)
			copied := filepath.Join(home, "honeypot-network")
			compose := "docker compose -f " + copied + "/dev.compose.yml up -d"
			m.assertPrintedCommandsSay(t, output,
				"-R\nnewcomer\n"+copied+"\n",
				compose+" --wait postgres redis\n", compose+"\n",
			)
		})
	}

	t.Run("Docker from snap and a clone that it can open", func(t *testing.T) {
		project, err := filepath.Abs("..")
		require.NoError(t, err)
		m := newMachine(t)
		m.move(t, dockerFromSnap)
		m.env = append(m.env, "ID=0", "SUDO_USER=newcomer")
		require.NoError(t, os.Mkdir(filepath.Join(m.other, "newcomer"), 0o750))

		for _, home := range []string{m.home, filepath.Join(m.other, "newcomer")} {
			clone := filepath.Join(home, "clone")
			require.NoError(t, os.Symlink(project, clone))

			command := "bash '" + clone + "/install.sh' --prefix tools"
			output, err := m.run(command)

			require.NoError(t, err, output)
			assert.NotContains(t, output, "cp -r ")
			assert.Contains(t, strings.ReplaceAll(output, `\`, ""),
				"docker compose -f "+clone+"/dev.compose.yml up -d\n",
			)
		}
	})
}

func (m *machine) assertPrintedCommandsSay(
	t *testing.T, output string, expected ...string,
) {
	t.Helper()

	commands := regexp.MustCompile(
		`(?m)^ +(?:dev commands: +)?((?:(?:sudo|doas) )?(?:cp|docker|cd) .+)$`,
	).FindAllStringSubmatch(output, -1)
	require.Len(t, commands, len(expected), output)
	for i, command := range commands {
		said, err := m.run(command[1])
		require.NoError(t, err, said)
		assert.Equal(t, expected[i], said)
	}
}

func TestInstallerPrintsCommandsThatCanBePasted(t *testing.T) {
	const visible = "my home/honeypot-network"
	const copyFirst = "\n  Docker from snap sees only the visible folders " +
		"of your home, so copy the project there first:\n    cp "
	project, err := filepath.Abs("..")
	require.NoError(t, err)

	for name, tt := range map[string]struct {
		before, after    moves
		command, project string
	}{
		"Docker from a package": {
			nil, nil, fromAPipe, filepath.Join("my home", clonedTo),
		},
		"Docker from snap": {dockerFromSnap, nil, fromAPipe, visible},
		"snap, and Docker from there afterwards": {
			moves{"tools/docker": "docker", "docker-from-snap": "tools/snap"},
			moves{"tools/snap": snapDocker},
			fromAPipe,
			visible,
		},
		"Docker from snap and a clone that it can open": {
			dockerFromSnap, nil, "bash ~/clone/install.sh", "my home/clone",
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			require.NoError(t, os.Symlink(
				project, filepath.Join(m.home, "clone"),
			))
			m.move(t, tt.before)
			output, err := m.run(tt.command)
			require.NoError(t, err, output)
			m.move(t, tt.after)

			project := filepath.Join(m.root, tt.project)
			compose := "docker compose -f " + project + "/dev.compose.yml up -d"
			expected := []string{
				compose + " --wait postgres redis\n", compose + "\n",
				"just in " + project + "\n",
			}
			if tt.project == visible {
				expected = append([]string{""}, expected...)
				assert.Contains(t, output, copyFirst)
			}
			m.assertPrintedCommandsSay(t, output, expected...)
		})
	}

	t.Run("a just that cannot read the recipes", func(t *testing.T) {
		m := newMachine(t)
		output, err := m.run(
			"just() { return 1; }; export -f just\n" + fromAPipe,
		)
		require.NoError(t, err, output)
		assert.NotContains(t, output, "dev commands")
	})
}
