/*
©AngelaMos | 2026
install_test.go

Tests for install.sh

Runs the real script with a PATH that holds only the tools it needs, a curl
that answers from the test, and a go that writes down what it was asked to
install. Nothing is downloaded, and everything lands in a temporary directory.
The directory for temporary files does not exist, because some systems let no
program run from it and others have little room there.

Tests:
  A release archive is installed when there is one, also for a version that is
    pinned without its leading v
  Without an archive the script builds the pinned version, or the latest one
  Without Go, or with one that is too old or cannot build, it brings a
    verified copy for the build and removes it again
  It downloads with wget as well, and with a curl that may not open files
  Tools that are missing and systems it does not know are named
  Nothing is left in the cache, even if the script is stopped twice
  A new terminal and a new login find portia
  The PATH line goes where the shell of the user looks, and when that file
    cannot be written, the script says what is left to do
  Next to another portia on the PATH, it says which one a terminal runs
  A cache folder that cannot be written is named, with what to do about it
  Folders of somebody else are named before it downloads anything: those in the
    home with the command that gives them back, any other with its owner
  An option it does not know or cannot use stops it before it does anything
  After sudo it uses no folder of the one who typed it, and names an older
    copy that this one keeps
  Root gets no folder on its PATH that somebody else can change
  Where nothing names the home, as in a cloud server that starts, it asks the
    system
*/

package portia

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeCurl = `#!/bin/bash
for argument; do
    case $previous in
        -o) [ -z "$IS_A_SNAP" ] || exit 23; exec > "$argument" ;;
        -w) WRITE_OUT=$argument ;;
    esac
    previous=$argument
done
github=https://github.com/CarterPerez-dev/portia/releases/download
case $* in
    *" https://api.github.com/repos/CarterPerez-dev/portia/releases/latest"*)
        [ -n "$LATEST" ] || exit 22
        printf '  "tag_name": "%s",\n' "$LATEST" ;;
    *" $github/v1.2.3/portia_1.2.3_linux_amd64.tar.gz"*)
        cat "$ROOT/${RELEASE:-release.tar.gz}" ;;
    *" https://go.dev/VERSION?m=text"*) printf 'go1.99.0\ntime 2026-01-01\n' ;;
    *" https://dl.google.com/go/go1.99.0.linux-amd64.tar.gz.sha256"*)
        printf '%s' "$GO_SHA256" ;;
    *" https://dl.google.com/go/go1.99.0.linux-amd64.tar.gz"*)
        cat "$ROOT/go.tar.gz" ;;
    *) exit 22 ;;
esac
printf '%s' "$WRITE_OUT"
`
	fakeWget = `#!/bin/bash
[ "$1" = -qO ] && exec "$ROOT/curl" -- "$3" > "$2"
`
	fakeShasum = `#!/bin/bash
[ "$1 $2" = "-a 256" ] && exec "$ROOT/sha256sum" "$3"
`
	fakeGo = `#!/bin/bash
[ -d "$PWD" ] || { echo "chdir $PWD: permission denied" >&2; exit 1; }
case "$0" in */go/bin/go) GO_VERSION=1.99.0 ;; esac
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
echo "go$GO_VERSION $1 ${@: -1}" >> "$ROOT/go-calls"
case " $CANNOT_BUILD " in *" $GO_VERSION "*) exit 1 ;; esac
case "$*" in *@v0.0.0) echo "unknown revision v0.0.0" >&2; exit 1 ;; esac
case "$GOBIN" in /*) ;; *) echo "GOBIN must be an absolute path" >&2; exit 1 ;; esac
cache="${GOCACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/go-build}"
case "$cache" in /*) ;; *) echo "GOCACHE is not defined" >&2; exit 1 ;; esac
mktemp -d > /dev/null || exit 1
module="${GOMODCACHE:-${GOPATH:-$HOME/go}/pkg/mod}/dependency"
mkdir -p "$module" "$cache" "${XDG_CONFIG_HOME:-$HOME/.config}/go"
mkdir -p "${GOPATH:-$HOME/go}/pkg/sumdb"
echo code > "$module/code.go"
[ -z "$GOPATH" ] || [ "$GOFLAGS" = -modcacherw ] || chmod 500 "$module"
cp "$ROOT/portia" "$GOBIN/portia"
[ -z "$CTRL_C" ] || { trap '' INT; kill -INT 0; }
`
	fakePortia = `#!/bin/sh
eval "$PORTIA_ENDS_WITH"
`
	fakeZsh = `#!/bin/bash
echo "a greeting from .zshenv"
eval "$ZSHENV"
eval "$2"
`
	fakeInstall = `#!/bin/bash
[ -z "$COPY_ENDS_WITH" ] || { echo part > "${@: -1}"; eval "$COPY_ENDS_WITH"; }
PATH=/usr/bin:/bin
exec install "$@"
`
	fakeRm = `#!/bin/bash
file="$(dirname "${@: -1}")"
[ ! -f "$file" ] || { echo "rm of macOS: Not a directory"; exit 1; }
PATH=/usr/bin:/bin
exec rm "$@"
`
	fakeUname = `#!/bin/bash
if [ "$1" = -s ]; then echo "${SYSTEM% *}"; else echo "${SYSTEM#* }"; fi
`
	fakeID = `#!/bin/bash
case $1 in
    -un) echo owner ;;
    -u) echo "${ID:-1000}" ;;
    UNKNOWN) exit 1 ;;
esac
`
	fakeStat = `#!/bin/bash
case ":$THEIRS:$SHARED:" in
    *":${@: -1}:"*) echo "${OWNER:-root}"; exit ;;
esac
PATH=/usr/bin:/bin
exec stat "$@"
`
	fakeSudo = `#!/bin/bash
exec "$@"
`
	fakeChown = `#!/bin/bash
printf '%s\n' "$@"
`
	fakeGetent = `#!/bin/bash
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::$ROOT/elsewhere/newcomer:/bin/bash"
`
	keepsHome     = "readonly HOME"
	severalOwners = keepsHome + `
[() {
    case $1:${THEIRS-}: in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${SHARED-}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}
`
	twoSignals = keepsHome + `
go() { [ "$1" = env ] && echo go1.26.0 || kill "-$SIGNAL" $$; }
set -T
trap '[ "${FUNCNAME[0]-}" != finish ] || kill "-$SIGNAL" $$' DEBUG
`
	stoppedRm = `#!/bin/bash
kill $$
PATH=/usr/bin:/bin
exec rm "$@"
`
	module = "github.com/CarterPerez-dev/portia/cmd/portia"

	timeLimit      = time.Minute
	ofSomebodyElse = "/usr"

	exportLine    = `export PATH="%s:$PATH"`
	fishLine      = `contains -- "%[1]s" $PATH; or set -gx PATH "%[1]s" $PATH`
	cannotWrite   = "cannot write to %s. Add this line to it yourself:  %s\n"
	cannotInstall = "  x cannot write to %s; choose another directory " +
		"with --prefix\nx install failed\n"
)

var statusOf = map[string]int{"HUP": 129, "INT": 130, "TERM": 143}

type moves map[string]string

type machine struct {
	root string
	home string
	env  []string
}

func TestInstaller(t *testing.T) {
	t.Parallel()

	const mine, brought = "1.26.0", "1.99.0"
	tests := map[string]struct {
		latest string
		pinned string
		mine   string
		fails  string
		built  string
		with   string
	}{
		"latest release":               {latest: "v1.2.3"},
		"pinned release":               {pinned: "v1.2.3"},
		"pinned release without the v": {pinned: "1.2.3"},
		"no release": {
			mine: mine, built: "latest", with: mine,
		},
		"no archive for the latest release": {
			latest: "v2.0.0", mine: mine, built: "v2.0.0", with: mine,
		},
		"no archive for the pinned version": {
			latest: "v1.2.3", pinned: "v0.9.0",
			mine: mine, built: "v0.9.0", with: mine,
		},
		"no archive for the pinned version without the v": {
			pinned: "0.9.0", mine: mine, built: "v0.9.0", with: mine,
		},
		"pinned to latest": {
			pinned: "latest", mine: mine, built: "latest", with: mine,
		},
		"no release and no Go": {built: "latest", with: brought},
		"no release and a Go that is too old": {
			mine: "1.20.14", built: "latest", with: brought,
		},
		"no release and a Go that is much too old": {
			mine: "1.9.7", built: "latest", with: brought,
		},
		"no release and a Go that cannot build": {
			mine: mine, fails: mine, built: "latest", with: brought,
		},
		"no archive for the pinned version and no Go": {
			pinned: "0.9.0", built: "v0.9.0", with: brought,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(
				t, "LATEST="+tc.latest, "PORTIA_VERSION="+tc.pinned,
				"GO_VERSION="+tc.mine, "CANNOT_BUILD="+tc.fails,
			)
			m.env = append(m.env, "GOMODCACHE="+m.home+"/modules")
			if tc.mine == "" {
				err := os.Remove(filepath.Join(m.root, "bin", "go"))
				require.NoError(t, err)
			}

			output, code := m.install(t)

			require.Zero(t, code, output)
			assert.Contains(t, output, "portia is ready")
			require.NoError(t, exec.Command(m.installed()).Run())
			if tc.with == mine {
				m.assertNoLeftovers(t)
			} else {
				assert.Equal(t,
					[]string{".bashrc", ".cache", ".portia", ".profile"},
					m.list(t, "home"))
				assert.Empty(t, m.list(t, "home/.cache"))
			}
			calls := filepath.Join(m.root, "go-calls")
			if tc.built == "" {
				assert.NoFileExists(t, calls)
				return
			}
			install := " install " + module + "@" + tc.built + "\n"
			expected := "go" + tc.with + install
			if tc.fails != "" {
				expected = "go" + tc.fails + install + expected
			}
			assert.Equal(t, expected, read(t, calls))
		})
	}
}

func TestInstallerBuildsWhereItCannotOpenTheCurrentFolder(t *testing.T) {
	t.Parallel()
	skipAsRoot(t)
	installer, err := filepath.Abs("install.sh")
	require.NoError(t, err)
	m := newMachine(t, "GO_VERSION=1.26.0", "INSTALLER="+installer)
	script := filepath.Join(m.root, "in-a-private-folder.sh")
	require.NoError(t, os.WriteFile(script, []byte(`mkdir -p private/folder
cd private/folder
chmod 0 ..; bash "$INSTALLER"; status=$?
chmod 700 ..; exit $status`), 0o600))

	output, code := m.run(t, script)

	require.Zero(t, code, output)
	assert.Equal(t, "go1.26.0 install "+module+"@latest\n",
		read(t, filepath.Join(m.root, "go-calls")))
}

func TestInstallerRefusesADamagedGo(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "GO_VERSION=1.20.14", "GO_SHA256=0123")

	output, code := m.install(t)

	assert.Equal(t, 1, code)
	assert.Contains(t, output, "does not match its checksum")
	assert.Contains(t, output, "install failed")
	assert.NoFileExists(t, filepath.Join(m.root, "go-calls"))
	assert.NoFileExists(t, m.installed())
	m.assertNoLeftovers(t)
}

func TestInstallerSaysWhichVersionsThereAre(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "GO_VERSION=1.26.0", "PORTIA_VERSION=v0.0.0")

	output, code := m.install(t)

	assert.Equal(t, 1, code)
	assert.Contains(t, output, "  ! the build with your Go failed; "+
		"trying again with one for this build only\n",
	)
	assert.Contains(t, output, "cannot build portia v0.0.0; its versions are")
	assert.Contains(t, output, "install failed")
	m.assertNoLeftovers(t)
}

func TestInstallerNeedsToolsOnlyWithoutAGoThatCanBuild(t *testing.T) {
	t.Parallel()
	const noArchive = "no tar or gzip to unpack a release"
	const noTar = "  x need tar and gzip; install them then re-run\n"

	for tool, messages := range map[string][]string{
		"curl": {
			"no curl or wget to download a release", "  x need curl or wget\n",
		},
		"tar":  {noArchive, noTar},
		"gzip": {noArchive, noTar},
	} {
		t.Run("without "+tool, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3", "GO_VERSION=1.26.0")
			require.NoError(t, os.Remove(filepath.Join(m.root, "bin", tool)))

			output, code := m.install(t)

			require.Zero(t, code, output)
			assert.Contains(t, output, "  ! "+messages[0]+"; will build from")

			m.env = append(m.env, "GO_VERSION=1.20.14")
			output, code = m.install(t)

			assert.Equal(t, 1, code)
			assert.Contains(t, output, messages[1]+"x install failed\n")
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerDownloadsWithTheToolsThatAreThere(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		env   string
		moves moves
	}{
		"a curl that may not open files itself":        {"IS_A_SNAP=yes", nil},
		"a curl that ends each answer with a new line": {"WRITE_OUT=\n", nil},
		"wget instead of curl": {
			"", moves{"bin/curl": "curl", "wget": "bin/wget"},
		},
		"shasum instead of sha256sum": {"", moves{
			"bin/sha256sum": "sha256sum", "shasum": "bin/shasum",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "GO_VERSION=", tc.env)
			for from, to := range tc.moves {
				require.NoError(t, os.Rename(
					filepath.Join(m.root, from), filepath.Join(m.root, to),
				))
			}

			output, code := m.install(t)

			require.Zero(t, code, output)
			assert.Contains(t,
				read(t, filepath.Join(m.root, "go-calls")), "go1.99.0 install ",
			)

			m.env = append(m.env, "LATEST=v1.2.3")
			output, code = m.install(t)

			require.Zero(t, code, output)
			assert.Contains(t, output, "downloaded the prebuilt v1.2.3")
		})
	}
}

func TestInstallerBuildsAVersionWhoseArchiveIsDamaged(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3", "GO_VERSION=1.26.0", "RELEASE=portia")

	output, code := m.install(t)

	require.Zero(t, code, output)
	assert.NotContains(t, output, "no prebuilt")
	assert.Equal(t, "go1.26.0 install "+module+"@v1.2.3\n",
		read(t, filepath.Join(m.root, "go-calls")))
}

func TestInstallerKnowsTheSystemItRunsOn(t *testing.T) {
	t.Parallel()

	for system, expected := range map[string]string{
		"Linux x86_64": "linux-amd64", "Linux aarch64": "linux-arm64",
		"Darwin x86_64": "darwin-amd64", "Darwin arm64": "darwin-arm64",
	} {
		t.Run(system, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "SYSTEM="+system)

			output := m.runInsteadOfInstalling(t, "", `echo "$OS-$ARCH"`)

			assert.Equal(t, expected+"\n", output)
		})
	}

	const useWSL = "Windows unsupported. Use WSL, or: go install " +
		module + "@latest"
	for system, message := range map[string]string{
		"FreeBSD amd64":      "unsupported OS: FreeBSD",
		"Linux riscv64":      "unsupported arch: riscv64",
		"MINGW64_NT x86_64":  useWSL,
		"CYGWIN_NT-10 amd64": useWSL,
	} {
		t.Run(system, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3", "SYSTEM="+system)

			output, code := m.install(t)

			assert.Equal(t, 1, code)
			assert.Contains(t, output, "  x "+message+"\nx install failed\n")
			assert.Empty(t, m.list(t, "home"))
		})
	}
}

func TestInstallerBuildsDespiteTheGoSettingsOfTheUser(t *testing.T) {
	t.Parallel()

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
				t.Parallel()
				m := newMachine(t, "GO_VERSION="+mine, setting)

				output, code := m.install(t)

				require.Zero(t, code, output)
				assert.Equal(t, builder+" install "+module+"@latest\n",
					read(t, filepath.Join(m.root, "go-calls")))
			})
		}
	}
}

func TestInstallerKeepsAPortiaThatWorksWhenTheNewOneIsOfNoUse(t *testing.T) {
	t.Parallel()
	const mine = "#!/bin/sh\necho mine\n"

	for problem, tc := range map[string]struct {
		code    int
		message string
	}{
		"PORTIA_ENDS_WITH=exit 126":   {1, "the new portia does not start, so"},
		"COPY_ENDS_WITH=exit 1":       {1, ".portia/bin; choose another directory"},
		"PORTIA_ENDS_WITH=kill $PPID": {statusOf["TERM"], "install failed"},
		"COPY_ENDS_WITH=kill $PPID":   {statusOf["TERM"], "install failed"},
	} {
		t.Run(problem, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3", problem)
			bin := filepath.Dir(m.installed())
			require.NoError(t, os.MkdirAll(bin, 0o755))
			err := os.WriteFile(m.installed(), []byte(mine), 0o755)
			require.NoError(t, err)

			output, code := m.install(t)

			assert.Equal(t, tc.code, code)
			assert.Contains(t, output, tc.message)
			assert.Equal(t, mine, read(t, m.installed()))
			assert.Equal(t, []string{"portia"}, m.list(t, "home/.portia/bin"))
		})
	}
}

func TestInstallerStopsWhenGoTakesTheCtrlCForItself(t *testing.T) {
	letProgramsReceiveSignals(t)
	m := newMachine(t, "GO_VERSION=1.26.0", "CTRL_C=yes")

	output, code := m.install(t)

	assert.Equal(t, statusOf["INT"], code, output)
	assert.NoDirExists(t, filepath.Join(m.home, ".portia"))
	m.assertNoLeftovers(t)
}

func letProgramsReceiveSignals(t *testing.T) {
	t.Helper()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(signals) })
}

func TestInstallerCleansUpEvenWhenItIsStoppedTwice(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	require.NoError(t, os.Rename(
		filepath.Join(m.root, "stopped-rm"), filepath.Join(m.root, "bin", "rm"),
	))

	output, code := m.install(t)

	require.Zero(t, code, output)
	m.assertNoLeftovers(t)
}

func TestInstallerCleansUpWhenTheSameSignalComesTwiceInARow(t *testing.T) {
	letProgramsReceiveSignals(t)

	for name, status := range statusOf {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, "SIGNAL="+name)
			signals := filepath.Join(m.root, "two-signals")
			m.env = append(m.env, "BASH_ENV="+signals)

			output, code := m.install(t)

			assert.Equal(t, status, code, output)
			assert.Contains(t, output, "install failed")
			m.assertNoLeftovers(t)
		})
	}
}

func TestInstallerReachesATerminalAndALogin(t *testing.T) {
	t.Parallel()

	for _, existing := range []string{
		"",
		".bashrc",
		".profile",
		".bash_login .profile",
		".bash_profile .bash_login .profile",
	} {
		t.Run("with "+existing, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3")
			for file := range strings.FieldsSeq(existing) {
				require.NoError(t, os.WriteFile(
					filepath.Join(m.home, file),
					[]byte("export EDITOR=vi\n"), 0o600,
				))
			}
			editor := `echo "$EDITOR"`
			terminal, login := m.ask(t, "-ic", editor), m.ask(t, "-lc", editor)

			for range 2 {
				output, code := m.install(t)
				require.Zero(t, code, output)
			}

			both := "command -v portia; " + editor
			assert.Equal(t, m.installed()+"\n"+terminal, m.ask(t, "-ic", both))
			assert.Equal(t, m.installed()+"\n"+login, m.ask(t, "-lc", both))
			assert.Equal(t, 1, strings.Count(
				read(t, filepath.Join(m.home, ".bashrc")), "export PATH=",
			))
		})
	}
}

func TestInstallerUsesAnotherDirectory(t *testing.T) {
	t.Parallel()

	for prefix, dir := range map[string]string{
		"tools": "elsewhere/tools", "my tools": "elsewhere/my tools",
		"~": "home", "~/tools": "home/tools",
	} {
		for _, options := range [][]string{
			{"--prefix", prefix}, {"--prefix=" + prefix},
		} {
			t.Run(fmt.Sprint(options), func(t *testing.T) {
				t.Parallel()
				m := newMachine(t, "LATEST=v1.2.3")

				output, code := m.install(t, options...)

				require.Zero(t, code, output)
				tools := filepath.Join(m.root, dir)
				assert.FileExists(t, filepath.Join(tools, "portia"))
				assert.Contains(t,
					read(t, filepath.Join(m.home, ".bashrc")),
					`export PATH="`+tools+`:$PATH"`,
				)
			})
		}
	}

	t.Run("--prefix /", func(t *testing.T) {
		t.Parallel()
		output := newMachine(t).runInsteadOfInstalling(
			t, "", `echo "$INSTALL_DIR"`, "--prefix", "/",
		)
		assert.Equal(t, "/\n", output)
	})
}

func TestInstallerLeavesTheStartupFilesAloneWhenThePATHIsRight(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	tools := filepath.Join(m.root, "elsewhere", "tools")
	m.env = append(m.env, "PATH="+filepath.Join(m.root, "bin")+":"+tools)

	output, code := m.install(t, "--prefix", "tools/")

	require.Zero(t, code, output)
	assert.FileExists(t, filepath.Join(tools, "portia"))
	assert.NoFileExists(t, filepath.Join(m.home, ".bashrc"))
	assert.NotContains(t, output, "  ! ")
}

func TestInstallerNamesADirectoryItCannotWriteTo(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	file := filepath.Join(m.root, "elsewhere", "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	output, code := m.install(t, "--prefix", "file")

	assert.Equal(t, 1, code)
	assert.Contains(t, output, "cannot write to "+file+"; choose another")
	assert.Contains(t, output, "install failed")
	assert.Empty(t, m.list(t, "home"))
}

func TestInstallerSaysAtOnceWhoCanWriteToADirectory(t *testing.T) {
	t.Parallel()
	const advice = " belongs to %s; run this %s or choose another directory " +
		"with --prefix"
	const nobody = " belongs to somebody without a name on this system; " +
		"choose another directory with --prefix"

	for name, tc := range map[string]struct{ owner, tool, env, message string }{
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
			t.Parallel()
			m := newMachine(t, strings.Fields("LATEST=v1.2.3 "+tc.env)...)
			theirs := filepath.Join(m.root, "elsewhere", "theirs")
			m.leaveToSomebodyElse(t, tc.owner, theirs)
			m.offer(t, tc.tool)

			output, code := m.install(t, "--prefix", "theirs/new")

			assert.Equal(t, 1, code)
			assert.Contains(t, output,
				"  x "+theirs+"/new"+tc.message+"\nx install failed\n",
			)
			assert.NotContains(t, output, "downloaded")
			assert.Empty(t, m.list(t, "home"))
		})
	}
}

func TestInstallerSaysWhichFoldersOfTheHomeItNeedsBack(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		owner, whose, tool, theirs, needed string
	}{
		"one": {"root", "root", "sudo", ".portia", ".portia"},
		"two in one line": {
			"root", "root", "doas", ".cache .portia", ".portia .cache",
		},
		"one with another in it": {
			"root", "root", "sudo", ".portia .portia/bin", ".portia",
		},
		"one of somebody without a name": {
			"UNKNOWN", "somebody else", "sudo", ".portia", ".portia",
		},
		"one that nobody here can give back": {
			"root", "root", "as root:", ".portia", ".portia",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3")
			m.home = filepath.Join(m.root, "my home")
			var theirs []string
			for folder := range strings.FieldsSeq(tc.theirs) {
				theirs = append(theirs, filepath.Join(m.home, folder))
			}
			m.leaveToSomebodyElse(t, tc.owner, theirs...)
			m.offer(t, strings.TrimSuffix(tc.tool, "as root:"))

			output, code := m.install(t)

			assert.Equal(t, 1, code)
			said := "  x parts of your home belong to " + tc.whose +
				". Run this installer again after:  " + tc.tool + " "
			assert.Contains(t, output, said)
			assert.NotContains(t, output, "downloaded")

			_, command, _ := strings.Cut(output, said)
			command, _, _ = strings.Cut(command, "\n")
			expected := "-R\nowner\n"
			for folder := range strings.FieldsSeq(tc.needed) {
				expected += filepath.Join(m.home, folder) + "\n"
			}
			assert.Equal(t, expected, m.ask(t, "-c", command))
		})
	}
}

func TestInstallerIsNotStoppedByFoldersThatItCanDoWithout(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		folder   string
		isShared bool
	}{
		"a neighbor in the cache": {".cache/other", false},
		"one that others share":   {".cache", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3")
			folder := filepath.Join(m.home, tc.folder)
			m.leaveToSomebodyElse(t, "root", folder)
			if tc.isShared {
				m.env = append(m.env, "THEIRS=", "SHARED="+folder)
			}

			output, code := m.install(t)

			require.Zero(t, code, output)
		})
	}

	t.Run("a link, which chown would not follow", func(t *testing.T) {
		t.Parallel()
		m := newMachine(t, "LATEST=v1.2.3")
		link := filepath.Join(m.home, ".portia")
		require.NoError(t, os.Symlink(filepath.Join(m.root, "elsewhere"), link))
		m.leaveToSomebodyElse(t, "root", link)

		output, code := m.install(t)

		assert.Equal(t, 1, code)
		assert.Contains(t, output, fmt.Sprintf(cannotInstall, link+"/bin"))
	})

	t.Run("the whole home, as root has another one", func(t *testing.T) {
		t.Parallel()
		m := newMachine(t, "LATEST=v1.2.3")
		m.leaveToSomebodyElse(t, "root", m.home)

		output, code := m.install(t)

		assert.Equal(t, 1, code)
		assert.Contains(t, output,
			fmt.Sprintf(cannotInstall, m.home+"/.portia/bin"),
		)
	})
}

func TestInstallerPutsNothingIntoAFolderWithTheNameOfTheProgram(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	folder := filepath.Join(m.root, "elsewhere", "portia")
	require.NoError(t, os.Mkdir(folder, 0o755))

	output, code := m.install(t, "--prefix", filepath.Dir(folder))

	assert.Equal(t, 1, code)
	assert.Contains(t, output, folder+" is a folder; choose another directory")
	assert.NotContains(t, output, "downloaded")
	assert.Empty(t, m.list(t, "elsewhere/portia"))
}

func TestInstallerDoesNothingWithAnOptionItCannotUse(t *testing.T) {
	t.Parallel()
	const needsDirectory = "--prefix needs a directory"

	for _, tc := range []struct {
		options []string
		code    int
		message string
	}{
		{[]string{"--prefix"}, 1, needsDirectory},
		{[]string{"--prefix", ""}, 1, needsDirectory},
		{[]string{"--prefix="}, 1, needsDirectory},
		{[]string{"--no-such-option"}, 1, "unknown option: --no-such-option"},
		{[]string{"--help"}, 0, "--prefix DIR"},
		{[]string{"-h"}, 0, "PORTIA_VERSION=v"},
	} {
		t.Run(fmt.Sprint(tc.options), func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3")

			output, code := m.install(t, tc.options...)

			assert.Equal(t, tc.code, code)
			assert.Contains(t, output, tc.message)
			for _, dir := range []string{"home", "elsewhere"} {
				entries, err := os.ReadDir(filepath.Join(m.root, dir))
				require.NoError(t, err)
				assert.Empty(t, entries)
			}
		})
	}
}

func TestInstallerWritesToTheFileThatTheShellReads(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		shell    string
		variable string
		file     string
		line     string
	}{
		"zsh": {"zsh", "", "home/.zshrc", exportLine},
		"zsh with ZDOTDIR": {
			"zsh", "ZDOTDIR", "elsewhere/.zshrc", exportLine,
		},
		"fish": {
			"fish", "", "home/.config/fish/conf.d/portia.fish", fishLine,
		},
		"fish with XDG_CONFIG_HOME": {
			"fish", "XDG_CONFIG_HOME", "elsewhere/fish/conf.d/portia.fish",
			fishLine,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The Go it brings for the build gets a config folder of its own
			m := newMachine(t, "GO_VERSION=", "SHELL=/bin/"+tc.shell)
			if tc.variable != "" {
				elsewhere := filepath.Join(m.root, "elsewhere")
				m.env = append(m.env, tc.variable+"="+elsewhere)
			}

			output, code := m.install(t)

			require.Zero(t, code, output)
			bin := filepath.Dir(m.installed())
			assert.Contains(t,
				read(t, filepath.Join(m.root, tc.file)),
				fmt.Sprintf(tc.line, bin)+"\n",
			)
		})
	}
}

func TestInstallerAsksZshForAFolderThatItDoesNotExport(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ zshenv, folder string }{
		"a fixed one": {"ZDOTDIR=$ROOT/elsewhere", "elsewhere"},
		"one in the folder for settings": {
			"ZDOTDIR=${XDG_CONFIG_HOME:-$HOME/.config}/zsh", "home/.config/zsh",
		},
		"the home, because no folder for settings is set": {
			"ZDOTDIR=${XDG_CONFIG_HOME:+$XDG_CONFIG_HOME/zsh}", "home",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The Go it brings for the build gets a config folder of its own
			m := newMachine(t,
				"GO_VERSION=", "SHELL=/bin/zsh", "ZSHENV="+tc.zshenv,
			)
			folder := filepath.Join(m.root, tc.folder)
			require.NoError(t, os.MkdirAll(folder, 0o755))
			require.NoError(t, os.WriteFile(
				filepath.Join(m.root, "bin", "zsh"), []byte(fakeZsh), 0o755,
			))

			output, code := m.install(t)

			require.Zero(t, code, output)
			assert.Contains(t,
				read(t, filepath.Join(folder, ".zshrc")), "export PATH=",
			)
		})
	}
}

func TestInstallerLeavesALoginAloneThatReadsBashrc(t *testing.T) {
	t.Parallel()
	const mine = "[ ! -f ~/.bashrc ] || . ~/.bashrc\n"
	m := newMachine(t, "LATEST=v1.2.3")
	profile := filepath.Join(m.home, ".profile")
	require.NoError(t, os.WriteFile(profile, []byte(mine), 0o600))

	output, code := m.install(t)

	require.Zero(t, code, output)
	assert.Equal(t, mine, read(t, profile))
	assert.Equal(t, m.installed()+"\n", m.ask(t, "-lc", "command -v portia"))
}

func TestInstallerLeavesTheSettingsOfOtherShellsToTheirUser(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3", "SHELL=/usr/bin/tcsh")

	output, code := m.install(t)

	require.Zero(t, code, output)
	assert.Contains(t, output,
		"  ! add "+filepath.Dir(m.installed())+" to the front of "+
			"the PATH in the settings of tcsh yourself\n",
	)
	assert.NotContains(t, output, "export PATH=")
	assert.Equal(t, []string{".cache", ".portia"}, m.list(t, "home"))
}

func TestInstallerSaysWhatIsLeftToDoWhenAFileCannotBeWritten(t *testing.T) {
	t.Parallel()
	const (
		newTerminal = "add that line and open a new one"
		newLogin    = "add that line and log in again"
	)

	for shell, tc := range map[string]struct{ file, line, hint string }{
		"bash": {".bashrc", exportLine, newTerminal},
		"sh":   {".profile", exportLine, newLogin},
		"ash":  {".profile", exportLine, newLogin},
		"dash": {".profile", exportLine, newLogin},
		"mksh": {".profile", exportLine, newLogin},
		"fish": {".config/fish/conf.d/portia.fish", fishLine, newTerminal},
	} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, "LATEST=v1.2.3", "SHELL=/bin/"+shell)
			// A folder in its place stops even root from writing the file
			file := filepath.Join(m.home, tc.file)
			require.NoError(t, os.MkdirAll(file, 0o755))

			output, code := m.install(t)

			require.Zero(t, code, output)
			line := fmt.Sprintf(tc.line, filepath.Dir(m.installed()))
			assert.Contains(t, output, fmt.Sprintf(cannotWrite, file, line))
			assert.Contains(t, output, "yet; "+tc.hint+", or run:")
		})
	}
}

func TestInstallerUsesAnotherCacheFolder(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "GO_VERSION=1.26.0", "XDG_CACHE_HOME=my cache")

	output, code := m.install(t)

	require.Zero(t, code, output)
	assert.DirExists(t, filepath.Join(m.root, "elsewhere", "my cache"))
	assert.Equal(t, "go1.26.0 install "+module+"@latest\n",
		read(t, filepath.Join(m.root, "go-calls")))
	m.assertNoLeftovers(t)
}

func TestInstallerNamesACacheFolderItCannotWriteTo(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	cache := filepath.Join(m.home, ".cache")
	require.NoError(t, os.WriteFile(cache, nil, 0o600))

	output, code := m.install(t)

	assert.Equal(t, 1, code)
	assert.Contains(t, output,
		"cannot write to "+cache+"; give the folder back to your user",
	)
	assert.Contains(t, output, "install failed")
	assert.NoFileExists(t, m.installed())
}

func TestInstallerSaysWhichPortiaATerminalRuns(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3")
	tools := filepath.Join(m.root, "bin")
	another := filepath.Join(tools, "portia")
	require.NoError(t, os.WriteFile(another, []byte("#!/bin/sh\n"), 0o755))
	bin := filepath.Dir(m.installed())

	output, code := m.install(t)

	require.Zero(t, code, output)
	assert.NotContains(t, output, "existing install")
	assert.Contains(t, output,
		"typing portia in this terminal still runs "+another+
			"; open a new one, and delete that file if it runs there too, "+
			"or run:",
	)
	assert.Contains(t, output, fmt.Sprintf(exportLine, bin))
	assert.Equal(t, m.installed()+"\n", m.ask(t, "-ic", "command -v portia"))

	m.env = append(m.env, "PATH="+tools+":"+bin)
	output, code = m.install(t)

	require.Zero(t, code, output)
	assert.Contains(t, output,
		"existing install at "+m.installed()+", updating",
	)
	assert.Contains(t, output, "portia -> "+m.installed()+"\n")
	assert.Contains(t, output, another+" comes first on your PATH")
	assert.NotContains(t, output, "export PATH=")
}

func TestInstallerSaysWhoFindsPortiaAfterSudo(t *testing.T) {
	t.Parallel()
	const onlyOwner = "  ! portia is installed for owner only; to use it as " +
		"newcomer, run the installer again without %s\n" +
		"  ! if a terminal of owner does not find portia, run:"

	for caller, tc := range map[string]struct{ prefix, dir, hint string }{
		"SUDO_USER=newcomer": {
			"~/bin", "home/bin", fmt.Sprintf(onlyOwner, "sudo"),
		},
		"DOAS_USER=newcomer": {
			"~", "home", fmt.Sprintf(onlyOwner, "doas"),
		},
		"SUDO_USER=somebody": {
			"tools", "elsewhere/tools",
			"  ! if your terminal does not find portia, run:",
		},
		"SHELL=/bin/tcsh SUDO_USER=somebody": {
			"tools", "elsewhere/tools",
			"  ! if your terminal does not find portia, run:",
		},
		"SUDO_USER=owner": {
			"~/bin", "home/bin",
			"  ! this terminal does not find portia yet; open a new one, or run:",
		},
	} {
		t.Run(caller+" into "+tc.prefix, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, strings.Fields("LATEST=v1.2.3 "+caller)...)

			output, code := m.install(t, "--prefix", tc.prefix)

			require.Zero(t, code, output)
			line := fmt.Sprintf(exportLine, filepath.Join(m.root, tc.dir))
			assert.Contains(t, output,
				"  portia is ready.\n\n"+tc.hint+"\n\n      "+line+"\n",
			)
		})
	}

	t.Run("next to an older one", func(t *testing.T) {
		t.Parallel()
		m := newMachine(t, "LATEST=v1.2.3", "SUDO_USER=newcomer")
		older := filepath.Join(m.root, "bin", "portia")
		require.NoError(t, os.WriteFile(older, []byte("#!/bin/sh\n"), 0o755))

		output, code := m.install(t, "--prefix", "tools")

		require.Zero(t, code, output)
		assert.Contains(t, output, "  ! if your terminal does not find portia "+
			"or still runs "+older+", run:\n",
		)
	})
}

func TestInstallerNamesACopyThatTheCallerKeepsAfterSudo(t *testing.T) {
	t.Parallel()
	const home = "elsewhere/newcomer"
	forAll := []string{"--prefix", "tools"}

	for name, tc := range map[string]struct {
		env, copyIn string
		options     []string
		isNamed     bool
	}{
		"where portia goes by default": {
			"ID=0 SUDO_USER=newcomer", ".portia/bin", forAll, true,
		},
		"where other tools go by default": {
			"ID=0 DOAS_USER=newcomer", ".local/bin", forAll, true,
		},
		"in a folder that nobody looks at": {
			"ID=0 SUDO_USER=newcomer", "bin", forAll, false,
		},
		"that is the new one": {
			"ID=0 SUDO_USER=newcomer", ".portia/bin",
			[]string{"--prefix", "newcomer/.portia/bin"},
			false,
		},
		"of somebody whom the system does not know": {
			"ID=0 SUDO_USER=stranger", ".portia/bin", forAll, false,
		},
		"next to one for root only": {
			"ID=0 SUDO_USER=newcomer", ".portia/bin", nil, false,
		},
		"next to one for another user": {
			"ID=1002 SUDO_USER=newcomer", ".portia/bin", forAll, false,
		},
		"without sudo": {"ID=0", ".portia/bin", forAll, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, strings.Fields("LATEST=v1.2.3 "+tc.env)...)
			folder := filepath.Join(m.root, home, tc.copyIn)
			require.NoError(t, os.MkdirAll(folder, 0o755))
			older := filepath.Join(folder, "portia")
			err := os.WriteFile(older, []byte("#!/bin/sh\n"), 0o755)
			require.NoError(t, err)

			output, code := m.install(t, tc.options...)

			require.Zero(t, code, output)
			hint := "  portia is ready.\n\n  ! if your terminal still runs " +
				older + ", delete that file\n"
			assert.Equal(t, tc.isNamed, strings.Contains(output, hint), output)
			assert.Equal(t, tc.isNamed, strings.Contains(output, "delete that"))
		})
	}
}

func TestInstallerAsksToBeRunByTheOwnerOfTheFolder(t *testing.T) {
	t.Parallel()
	const keptHome = "HOME=" + ofSomebodyElse
	const newFolder = ofSomebodyElse + "/new"
	const without = "run this as %s, without %s; " +
		"it asks for the rights of root where it needs them"
	skipAsRoot(t)
	owner := ownerOf(t, ofSomebodyElse)

	for _, tc := range []struct {
		env, message string
		options      []string
	}{
		{
			keptHome + " SUDO_USER=newcomer",
			fmt.Sprintf(without, "newcomer", "sudo"), nil,
		},
		{
			keptHome + " DOAS_USER=newcomer",
			fmt.Sprintf(without, "newcomer", "doas"), nil,
		},
		{
			keptHome + " SUDO_USER=newcomer",
			fmt.Sprintf(without, "newcomer", "sudo"),
			[]string{"--prefix=~"},
		},
		{
			"ID=0 SUDO_USER=" + owner,
			fmt.Sprintf(without, owner, "sudo"),
			[]string{"--prefix", newFolder},
		},
	} {
		t.Run(fmt.Sprint(tc.env, tc.options), func(t *testing.T) {
			t.Parallel()
			m := newMachine(t, strings.Fields("LATEST=v1.2.3 "+tc.env)...)

			output, code := m.install(t, tc.options...)

			assert.Equal(t, 1, code)
			assert.Equal(t, "  x "+tc.message+"\nx install failed\n", output)
		})
	}

	t.Run("a link to the folder", func(t *testing.T) {
		t.Parallel()
		m := newMachine(t, "ID=0", "SUDO_USER=newcomer")
		link := filepath.Join(m.root, "elsewhere", "link")
		require.NoError(t, os.Symlink(ofSomebodyElse, link))

		output, code := m.install(t, "--prefix", "link")

		assert.Equal(t, 1, code)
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
	t.Parallel()
	m := newMachine(t, "LATEST=v1.2.3", "ID=0")
	tools := filepath.Join(m.root, "elsewhere", "tools")
	line := fmt.Sprintf(exportLine, tools) + "\n"

	output, code := m.install(t, "--prefix", "tools")

	require.Zero(t, code, output)
	if os.Geteuid() == 0 {
		assert.Contains(t, read(t, filepath.Join(m.home, ".bashrc")), line,
			"root owns all folders above",
		)
		return
	}
	assert.Contains(t, output, "  ! this terminal does not find portia yet; "+
		"add "+tools+" to the PATH of whoever uses it, or run:\n\n      "+line,
	)
	assert.NoFileExists(t, filepath.Join(m.home, ".bashrc"))
	assert.NoFileExists(t, filepath.Join(m.home, ".profile"))

	const wireAsRootsOwn = "others_can_change() { return 1; }\nwire_path"
	m.runInsteadOfInstalling(t, "", wireAsRootsOwn, "--prefix", "/opt/tools")

	assert.Contains(t,
		read(t, filepath.Join(m.home, ".bashrc")),
		fmt.Sprintf(exportLine, "/opt/tools"),
	)
}

func homeOfWhoeverRunsThis(t *testing.T) string {
	t.Helper()
	home, err := exec.Command("bash", "-c", "unset HOME; echo ~").Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(home))
}

func TestInstallerFindsTheHomeWhereNothingNamesIt(t *testing.T) {
	t.Parallel()
	const showFolders = `
echo "$CACHE_DIR"
echo "$INSTALL_DIR"
/usr/bin/env | grep ^HOME=`
	home := homeOfWhoeverRunsThis(t)

	for name, before := range map[string]string{
		"not set": "unset HOME", "empty": "export HOME=",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			output := newMachine(t).runInsteadOfInstalling(
				t, before, showFolders,
			)

			assert.Equal(t, home+"/.cache\n"+home+"/.portia/bin\nHOME="+home+
				"\n", output,
			)
		})
	}
}

func TestInstallerUsesNoFolderThatSudoKept(t *testing.T) {
	t.Parallel()
	const showFolders = `
echo "$CACHE_DIR"
echo "$CONFIG_DIR"
/usr/bin/env | grep -E "^(HOME|XDG_|ZDOTDIR|GOPATH|GO.*CACHE)" | sort`
	skipAsRoot(t)
	realHome, mine := homeOfWhoeverRunsThis(t), t.TempDir()

	const sudo, doas = "SUDO_USER=newcomer", "DOAS_USER=newcomer"
	for name, tc := range map[string]struct {
		env, home, folder, expectedHome string
		staysInUse                      bool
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
			t.Parallel()
			m := newMachine(t, "HOME="+tc.home, tc.env)
			expected := []string{
				tc.expectedHome + "/.cache", tc.expectedHome + "/.config",
				"HOME=" + tc.expectedHome,
			}
			if tc.staysInUse {
				expected = []string{
					tc.folder, tc.folder, "GOCACHE=" + tc.folder,
					"GOMODCACHE=" + tc.folder, "GOPATH=" + tc.folder,
					"HOME=" + tc.expectedHome, "XDG_CACHE_HOME=" + tc.folder,
					"XDG_CONFIG_HOME=" + tc.folder, "ZDOTDIR=" + tc.folder,
				}
			}
			for _, variable := range []string{
				"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR",
				"GOPATH", "GOMODCACHE", "GOCACHE",
			} {
				m.env = append(m.env, variable+"="+tc.folder)
			}

			output := m.runInsteadOfInstalling(
				t, "", showFolders, "--prefix", "/new/tools",
			)

			shown := strings.Split(strings.TrimSpace(output), "\n")
			assert.Equal(t, expected, shown)
		})
	}
}

func TestInstallerLetsEverybodyRunWhatRootInstallsForThem(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		id, dir string
		mode    os.FileMode
	}{
		{"0", "new/bin", 0o755},
		{"0", "home/new/bin", 0o700},
		{"1000", "new/bin", 0o700},
	} {
		t.Run(tc.id+" into "+tc.dir, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t,
				"LATEST=v1.2.3", "ID="+tc.id, "SUDO_USER=newcomer",
			)
			require.NoError(t, os.WriteFile(
				filepath.Join(m.root, "keeps-home"),
				[]byte(keepsHome+"\numask 077\n"), 0o600,
			))
			dir := filepath.Join(m.root, tc.dir)

			output, code := m.install(t, "--prefix", dir)

			require.Zero(t, code, output)
			for path, mode := range map[string]os.FileMode{
				filepath.Dir(dir): tc.mode, dir: tc.mode,
				filepath.Join(dir, "portia"): 0o755,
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

func newMachine(t *testing.T, env ...string) machine {
	t.Helper()
	root := t.TempDir()
	m := machine{root: root, home: filepath.Join(root, "home"), env: env}
	for _, dir := range []string{"bin", "home", "elsewhere", "go/bin"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	for _, tool := range []string{
		"basename", "bash", "cat", "chmod", "cp", "cut", "dirname", "du",
		"grep", "gzip", "head", "mkdir", "mktemp", "mv", "sed", "sh",
		"sha256sum", "sort", "tar",
	} {
		path, err := exec.LookPath(tool)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(path, filepath.Join(root, "bin", tool)))
	}
	for path, script := range map[string]string{
		"bin/curl": fakeCurl, "bin/go": fakeGo, "bin/uname": fakeUname,
		"bin/id": fakeID, "bin/install": fakeInstall, "bin/rm": fakeRm,
		"bin/getent": fakeGetent, "bin/stat": fakeStat, "bin/chown": fakeChown,
		"wget": fakeWget, "shasum": fakeShasum, "sudo": fakeSudo,
		"go/bin/go": fakeGo, "stopped-rm": stoppedRm, "portia": fakePortia,
		"keeps-home": keepsHome, "two-signals": twoSignals,
		"several-owners": severalOwners,
	} {
		require.NoError(t, os.WriteFile(
			filepath.Join(root, path), []byte(script), 0o755,
		))
	}
	for archive, content := range map[string]string{
		"release.tar.gz": "portia", "go.tar.gz": "go",
	} {
		require.NoError(t, exec.Command("tar", "-czf",
			filepath.Join(root, archive), "-C", root, content).Run())
	}
	return m
}

func (m *machine) leaveToSomebodyElse(
	t *testing.T, owner string, folders ...string,
) {
	t.Helper()
	for _, folder := range folders {
		require.NoError(t, os.MkdirAll(folder, 0o755))
	}
	m.env = append(m.env,
		"BASH_ENV="+filepath.Join(m.root, "several-owners"),
		"OWNER="+owner, "THEIRS="+strings.Join(folders, ":"),
	)
}

func (m machine) offer(t *testing.T, tool string) {
	t.Helper()
	if tool == "" {
		return
	}
	require.NoError(t, os.Rename(
		filepath.Join(m.root, "sudo"), filepath.Join(m.root, "bin", tool),
	))
}

func (m machine) install(t *testing.T, options ...string) (string, int) {
	t.Helper()
	script, err := filepath.Abs("install.sh")
	require.NoError(t, err)
	return m.run(t, script, options...)
}

func (m machine) runInsteadOfInstalling(
	t *testing.T, before, after string, options ...string,
) string {
	t.Helper()
	prepares, isCut := strings.CutSuffix(
		read(t, "install.sh"), "main </dev/null\n",
	)
	require.True(t, isCut)
	script := filepath.Join(m.root, "prepares.sh")
	require.NoError(t, os.WriteFile(
		script, []byte(before+"\n"+prepares+after), 0o600,
	))
	m.env = append(m.env, "BASH_ENV=")

	output, code := m.run(t, script, options...)

	require.Zero(t, code, output)
	return output
}

func (m machine) run(
	t *testing.T, script string, options ...string,
) (string, int) {
	t.Helper()
	archive := sha256.Sum256(
		[]byte(read(t, filepath.Join(m.root, "go.tar.gz"))),
	)

	ctx, cancel := context.WithTimeout(t.Context(), timeLimit)
	defer cancel()
	cmd := exec.CommandContext(
		ctx, filepath.Join(m.root, "bin", "bash"),
		append([]string{script}, options...)...,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Dir = filepath.Join(m.root, "elsewhere")
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(m.root, "bin"),
		"HOME=" + m.home,
		"BASH_ENV=" + filepath.Join(m.root, "keeps-home"),
		"TMPDIR=" + filepath.Join(m.root, "no-such-folder"),
		"SHELL=/bin/bash",
		"SYSTEM=Linux x86_64",
		"ROOT=" + m.root,
		fmt.Sprintf("GO_SHA256=%x", archive),
	}, m.env...)
	output, err := cmd.CombinedOutput()
	if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) {
		require.NoError(t, err)
	}
	return string(output), cmd.ProcessState.ExitCode()
}

func (m machine) installed() string {
	return filepath.Join(m.home, ".portia", "bin", "portia")
}

func (m machine) ask(t *testing.T, option, command string) string {
	t.Helper()
	cmd := exec.Command("bash", option, command)
	cmd.Env = []string{"PATH=" + filepath.Join(m.root, "bin"), "HOME=" + m.home}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	answer, err := cmd.Output()
	require.NoError(t, err)
	return string(answer)
}

func (m machine) list(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(m.root, folder))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func (m machine) assertNoLeftovers(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(
		filepath.Join(m.root, "*", "*cache", "portia-build.*"),
	)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func read(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}
