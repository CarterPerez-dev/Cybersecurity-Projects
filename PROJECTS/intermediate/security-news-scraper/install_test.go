/*
©AngelaMos | 2026
install_test.go

Tests for install.sh on a machine that is made of stand-ins

newMachine gives each test a home with a blank in its name and a PATH with a few
real tools and scripts in place of git, Go, curl, sudo and the package managers.
One of them hands out a release that the test has packed. So nothing is
downloaded or installed, and nobody becomes root.

Tests:
  A release that matches its checksum is installed, and a damaged one is not
  Without a release nadezhda is built, with a Go for this build if yours is no use
  A run that fails or is stopped leaves nothing behind, and an old copy stays
  The PATH goes into the file that the shell of the user reads
  Folders of somebody else are named, with the command that gives them back
  An option that cannot be used, and --help, change nothing

Connects to:
  install.sh - the script under test
*/

package nadezhda

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	workingBinary = "#!/bin/sh\necho nadezhda 9.9.9\n"

	exportLine    = `export PATH="%s:$PATH"`
	fishLine      = `contains -- "%[1]s" $PATH; or set -gx PATH "%[1]s" $PATH`
	cannotInstall = "  x cannot write to %s; choose another directory with --prefix\nx install failed\n"

	workingGo = `#!/bin/sh
case $GOROOT$GOTOOLCHAIN$GO111MODULE$GOWORK$GOEXPERIMENT$GOTMPDIR$GOAMD64$GOARM64 in *broken*) exit 2 ;; esac
case "$GOFLAGS $*" in "-mod=vendor build"*-mod=readonly*) ;; "-mod=vendor build"*) exit 1 ;; esac
case "$*" in
    "env GOVERSION")
        case $0$PWD in */go/bin/go/*|*/bin/go/) echo go1.26.5 ;; *) exit 1 ;; esac ;;
    env*) echo "$2" ;;
    build*-buildvcs=false*)
        [ -d ./cmd/nadezhda ] || { echo "stat $PWD/cmd/nadezhda: directory not found" >&2; exit 1; }
        [ "$GOOS $GOARCH $CANNOT_BUILD" = "GOHOSTOS GOHOSTARCH " ] || exit 1
        mktemp -d > /dev/null || exit 1
        cache=${GOCACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/go-build}
        case $cache in /*) ;; *) echo "GOCACHE is not defined" >&2; exit 1 ;; esac
        module=${GOMODCACHE:-${GOPATH:-$HOME/go}/pkg/mod}/dependency
        mkdir -p "$module" "$cache" "${XDG_CONFIG_HOME:-$HOME/.config}/go" "${GOPATH:-$HOME/go}/pkg/sumdb"
        echo code > "$module/code.go"
        [ -z "$GOPATH" ] || [ "$GOFLAGS" = -modcacherw ] || chmod 500 "$module"
        while [ "$1" != -o ]; do shift; done
        printf '#!/bin/sh\necho nadezhda built with CGO_ENABLED=%s\n' "$CGO_ENABLED" > "$2"
        chmod +x "$2"
        [ "$CTRL_C" != build ] || { trap '' INT; kill -INT 0; } ;;
    build*) echo "error obtaining VCS status: exit status 128" >&2; exit 1 ;;
esac
`
	damagedRelease = `
    https://api.github.com/*) printf '{\n  "tag_name": "v9.9.9",\n}\n' ;;
    */v9.9.9/nadezhda_9.9.9_linux_amd64.tar.gz) echo "not an archive" ;;`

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
go() { if [ "$1" = env ]; then echo go1.26.5; else kill "-$SIGNAL" $$; fi; }
set -T
trap 'if [ "${FUNCNAME[0]-}" = finish ]; then kill "-$SIGNAL" $$; fi' DEBUG
`
	timeLimit      = time.Minute
	ofSomebodyElse = "/usr"
)

var statusOf = map[string]int{"HUP": 129, "INT": 130, "TERM": 143}

type machine struct {
	t    *testing.T
	root string
	home string
	bin  string
	env  []string
}

func newMachine(t *testing.T, release string) machine {
	t.Helper()
	root := t.TempDir()
	m := machine{t: t, root: root, home: filepath.Join(root, "my home"), bin: filepath.Join(root, "bin")}
	for _, dir := range []string{m.home, m.bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m.write(".bashrc", "")
	for _, tool := range []string{
		"basename", "bash", "cat", "chmod", "cp", "cut", "date", "dirname", "du", "grep", "gzip", "head", "mkdir", "mktemp", "mv", "sed",
		"sh", "sha256sum", "sort", "tar",
	} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("the installer needs %s: %v", tool, err)
		}
		if err := os.Symlink(path, filepath.Join(m.bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	archive := m.pack("nadezhda", release)
	m.command("uname", `case "$1" in -s) echo "${SYSTEM% *}" ;; -m) echo "${SYSTEM#* }" ;; esac`)
	m.command("id", `case "$1" in -un) echo owner ;; -u) echo "${ID:-1000}" ;; UNKNOWN) exit 1 ;; esac`)
	m.command("stat", `for last in "$@"; do :; done
case ":$THEIRS:$SHARED:" in *":$last:"*) echo "${OWNER:-root}"; exit ;; esac
PATH=/usr/bin:/bin; exec stat "$@"`)
	m.command("chown", `printf '%s\n' "$@"`)
	m.command("getent", `[ "$*" = "passwd newcomer" ] && echo "newcomer:x:1001:1001::`+filepath.Join(root, "newcomer")+`:/bin/bash"`)
	m.command("just", `echo "just in $PWD"`)
	m.command("install", `for last in "$@"; do :; done
[ -z "$COPY_ENDS_WITH" ] || { echo part > "$last"; eval "$COPY_ENDS_WITH"; }
PATH=/usr/bin:/bin; exec install "$@"`)
	m.command("rm", `for last in "$@"; do :; done
[ ! -f "${last%/*}" ] || { echo "rm of macOS: Not a directory"; exit 1; }
PATH=/usr/bin:/bin; exec rm "$@"`)
	m.downloads(`
    https://api.github.com/*) printf '{\n  "tag_name": "v9.9.9",\n}\n' ;;
    */v9.9.9/nadezhda_9.9.9_linux_amd64.tar.gz) cat "` + archive + `" ;;`)
	m.env = []string{
		"HOME=" + m.home, "PATH=" + m.bin, "SHELL=/bin/bash", "SYSTEM=Linux x86_64", "TMPDIR=" + filepath.Join(root, "no-such-folder"),
	}
	m.startEveryBashWith(keepsHome)
	return m
}

func newMachineWithRelease(t *testing.T) machine {
	t.Helper()
	return newMachine(t, workingBinary)
}

func newMachineWithoutRelease(t *testing.T) machine {
	t.Helper()
	m := newMachine(t, workingBinary)
	m.downloads("")
	m.command("git", `for last in "$@"; do :; done
[ -d "$PWD" ] || exit 128
if [ "$3" = pull ]; then [ -z "$OFFLINE" ] || exit 1; echo news > "$2/pulled"; fi
if [ "$1" = clone ]; then
    [ ! -e "$last" ] || exit 128
    case $* in *" core.autocrlf=false "*) end= ;; *) end=$(printf '\r') ;; esac
    mkdir -p "$last/.git"
    echo "module github.com/CarterPerez-dev/${CLONED:-nadezhda}$end" > "$last/go.mod"
    [ -z "$INTERRUPTED" ] || exit 130
    mkdir -p "$last/cmd/nadezhda"
fi`)
	m.command("go", workingGo)
	return m
}

func (m machine) write(name, content string) {
	m.t.Helper()
	path := filepath.Join(m.home, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) read(name string) string {
	m.t.Helper()
	content, err := os.ReadFile(filepath.Join(m.home, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		m.t.Fatal(err)
	}
	return string(content)
}

func (m machine) list(folder string) []string {
	m.t.Helper()
	entries, err := os.ReadDir(filepath.Join(m.home, folder))
	if err != nil {
		m.t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func (m machine) command(name, script string) {
	m.t.Helper()
	if err := os.WriteFile(filepath.Join(m.bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) uninstall(tool string) {
	m.t.Helper()
	if err := os.Remove(filepath.Join(m.bin, tool)); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) startEveryBashWith(commands string) {
	m.t.Helper()
	file := filepath.Join(m.root, "bash-env")
	if err := os.WriteFile(file, []byte(commands), 0o600); err != nil {
		m.t.Fatal(err)
	}
	m.env = append(m.env, "BASH_ENV="+file)
}

func (m machine) offerAsPackage(tool, manager string) {
	m.t.Helper()
	installed, packaged := filepath.Join(m.bin, tool), filepath.Join(m.bin, tool+".deb")
	if err := os.Rename(installed, packaged); err != nil {
		m.t.Fatal(err)
	}
	m.command(manager, `echo "`+manager+` $*"
[ "$1" != "$CTRL_C" ] || { trap '' INT; kill -INT 0; }
[ "$1" != update ] || exit "${UPDATE_EXITS_WITH:-0}"
[ -z "$PACKAGES_ARE_GONE" ] || exit 1
case " $* " in *" `+tool+` "*) mv "`+packaged+`" "`+installed+`" ;; esac
exit "${INSTALL_EXITS_WITH:-0}"`)
}

func (m *machine) offerNextToABrokenPackage(tool string) {
	m.t.Helper()
	m.offerAsPackage(tool, "dnf")
	m.env = append(m.env, "INSTALL_EXITS_WITH=100")
}

func (m *machine) leaveToSomebodyElse(owner string, folders ...string) {
	m.t.Helper()
	for _, folder := range folders {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			m.t.Fatal(err)
		}
	}
	m.startEveryBashWith(severalOwners)
	m.env = append(m.env, "OWNER="+owner, "THEIRS="+strings.Join(folders, ":"))
}

func (m machine) downloads(answers string) {
	m.t.Helper()
	m.command("curl", `for arg in "$@"; do
    case "$previous" in
        -o) [ -z "$IS_A_SNAP" ] || exit 23; exec > "$arg" ;;
        -w) WRITE_OUT=$arg ;;
    esac
    case "$arg" in https://*) url="$arg" ;; esac
    previous="$arg"
done
case "$url" in`+answers+`
    *) exit 22 ;;
esac
printf %s "$WRITE_OUT"`)
}

func (m machine) replaceTool(missing, instead, script string) {
	m.t.Helper()
	hidden := filepath.Join(m.root, missing)
	if err := os.Rename(filepath.Join(m.bin, missing), hidden); err != nil {
		m.t.Fatal(err)
	}
	m.command(instead, fmt.Sprintf(script, hidden))
}

func (m machine) pack(name, content string) string {
	m.t.Helper()
	path := filepath.Join(m.root, filepath.Base(name)+".tgz")
	file, err := os.Create(path)
	if err != nil {
		m.t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}); err != nil {
		m.t.Fatal(err)
	}
	if _, err := archive.Write([]byte(content)); err != nil {
		m.t.Fatal(err)
	}
	for _, finish := range []func() error{archive.Close, compressed.Close, file.Close} {
		if err := finish(); err != nil {
			m.t.Fatal(err)
		}
	}
	return path
}

func (m machine) shell(script string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(m.t.Context(), timeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(m.bin, "bash"), append([]string{"-c", script, "bash"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Dir = m.home
	cmd.Env = m.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (m machine) install(args ...string) (string, error) {
	m.t.Helper()
	script, err := filepath.Abs("install.sh")
	if err != nil {
		m.t.Fatal(err)
	}
	out, err := m.shell(`installer="$1"; shift; exec bash -s -- "$@" < "$installer"`, append([]string{script}, args...)...)
	if left, _ := filepath.Glob(filepath.Join(m.home, "*cache", "nadezhda-build.*")); len(left) > 0 {
		m.t.Errorf("the installer left %q behind", left)
	}
	return out, err
}

func (m machine) runInsteadOfInstalling(before, after string, args ...string) string {
	m.t.Helper()
	installer, err := os.ReadFile("install.sh")
	if err != nil {
		m.t.Fatal(err)
	}
	prepares, isCut := strings.CutSuffix(string(installer), "main </dev/null\n")
	if !isCut {
		m.t.Fatal("the last line of install.sh is not the one that installs")
	}
	m.startEveryBashWith("")
	out, err := m.shell(before+"\n"+prepares+after, args...)
	if err != nil {
		m.t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func TestInstallerSaysHowToReachTheCommandFromThisTerminal(t *testing.T) {
	m := newMachine(t, workingBinary)
	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	hint := regexp.MustCompile(`(?m)^\s*(export PATH=.*)$`).FindStringSubmatch(out)
	if hint == nil {
		t.Fatalf("this terminal cannot find nadezhda and the installer does not say what to do:\n%s", out)
	}
	if out, err := m.shell(hint[1] + "\nnadezhda version"); err != nil || !strings.Contains(out, "9.9.9") {
		t.Errorf("after running %q: %v\n%s", hint[1], err, out)
	}
	if out, err := m.shell(". ~/.bashrc\nnadezhda version"); err != nil || !strings.Contains(out, "9.9.9") {
		t.Errorf("in a new terminal: %v\n%s", err, out)
	}
}

func TestInstallerWritesToTheFileThatTheShellReads(t *testing.T) {
	for name, tc := range map[string]struct{ shell, variable, file, line string }{
		"zsh":                       {"zsh", "", ".zshrc", exportLine},
		"zsh with ZDOTDIR":          {"zsh", "ZDOTDIR", "mine/.zshrc", exportLine},
		"fish":                      {"fish", "", ".config/fish/conf.d/nadezhda.fish", fishLine},
		"fish with XDG_CONFIG_HOME": {"fish", "XDG_CONFIG_HOME", "mine/fish/conf.d/nadezhda.fish", fishLine},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.uninstall("go")
			m.offerGo(correctChecksum)
			m.write("mine/notes", "")
			m.env = append(m.env, "SHELL=/bin/"+tc.shell)
			if tc.variable != "" {
				m.env = append(m.env, tc.variable+"="+filepath.Join(m.home, "mine"))
			}
			if out, err := m.install(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			want := fmt.Sprintf(tc.line, filepath.Join(m.home, ".local", "bin")) + "\n"
			if got := m.read(tc.file); !strings.HasSuffix(got, want) {
				t.Errorf("%s = %q, want %q in it", tc.file, got, want)
			}
		})
	}
}

func TestInstallerAsksZshForAFolderThatItDoesNotExport(t *testing.T) {
	for name, tc := range map[string]struct{ zshenv, folder string }{
		"a fixed one":                                     {"ZDOTDIR=$HOME/mine", "mine"},
		"one in the folder for settings":                  {"ZDOTDIR=${XDG_CONFIG_HOME:-$HOME/.config}/zsh", ".config/zsh"},
		"the home, because no folder for settings is set": {"ZDOTDIR=${XDG_CONFIG_HOME:+$XDG_CONFIG_HOME/zsh}", "."},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.uninstall("go")
			m.offerGo(correctChecksum)
			m.write(tc.folder+"/notes", "")
			m.command("zsh", `echo "a greeting from .zshenv"; `+tc.zshenv+`; eval "$2"`)
			m.env = append(m.env, "SHELL=/bin/zsh")
			if out, err := m.install(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			if got := m.read(tc.folder + "/.zshrc"); !strings.Contains(got, "export PATH=") {
				t.Errorf("%s/.zshrc = %q, want the PATH line in it", tc.folder, got)
			}
		})
	}
}

func TestInstallerLeavesTheSettingsOfOtherShellsToTheirUser(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.env = append(m.env, "SHELL=/usr/bin/tcsh")
	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	want := "  ! add " + filepath.Join(m.home, ".local", "bin") + " to the front of the PATH in the settings of tcsh yourself\n"
	if !strings.Contains(out, want) || strings.Contains(out, "export PATH=") {
		t.Errorf("want %q and no line for another shell in:\n%s", want, out)
	}
	if got := m.list("."); !slices.Equal(got, []string{".bashrc", ".cache", ".local"}) {
		t.Errorf("the installer left %q in the home", got)
	}
}

func TestInstallerSaysWhatIsLeftToDoWhenAFileCannotBeWritten(t *testing.T) {
	for shell, tc := range map[string]struct{ file, line, hint string }{
		"bash": {".bashrc", exportLine, "add that line and open a new one"},
		"sh":   {".profile", exportLine, "add that line and log in again"},
		"ash":  {".profile", exportLine, "add that line and log in again"},
		"dash": {".profile", exportLine, "add that line and log in again"},
		"mksh": {".profile", exportLine, "add that line and log in again"},
		"fish": {".config/fish/conf.d/nadezhda.fish", fishLine, "add that line and open a new one"},
	} {
		t.Run(shell, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, "SHELL=/bin/"+shell)
			if err := os.Remove(filepath.Join(m.home, ".bashrc")); err != nil {
				t.Fatal(err)
			}
			m.write(tc.file+"/notes", "")
			out, err := m.install()
			if err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			line := fmt.Sprintf(tc.line, filepath.Join(m.home, ".local", "bin"))
			for _, want := range []string{
				"cannot write to " + filepath.Join(m.home, tc.file) + ". Add this line to it yourself:  " + line + "\n",
				"yet; " + tc.hint + ", or run:",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the output does not say %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestInstallerSaysWhichNadezhdaATerminalRuns(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.command("nadezhda", "echo another nadezhda")
	another, bin := filepath.Join(m.bin, "nadezhda"), filepath.Join(m.home, ".local", "bin")
	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	want := "typing nadezhda in this terminal still runs " + another +
		"; open a new one, and delete that file if it runs there too, or run:"
	if !strings.Contains(out, want) || strings.Contains(out, "existing install") {
		t.Errorf("want %q and no word of an update in:\n%s", want, out)
	}
	if out, err := m.shell(". ~/.bashrc\nnadezhda version"); err != nil || !strings.Contains(out, "9.9.9") {
		t.Errorf("in a new terminal: %v\n%s", err, out)
	}

	m.env = append(m.env, "PATH="+m.bin+":"+bin)
	out, err = m.install()
	if err != nil {
		t.Fatalf("the next install: %v\n%s", err, out)
	}
	for _, want := range []string{
		"existing install at " + filepath.Join(bin, "nadezhda") + ", updating",
		"nadezhda -> " + filepath.Join(bin, "nadezhda") + "\n",
		another + " comes first on your PATH",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "export PATH=") {
		t.Errorf("no line changes which one this PATH finds first:\n%s", out)
	}
}

func TestInstallerSaysWhoFindsNadezhdaAfterSudo(t *testing.T) {
	const onlyOwner = "  ! nadezhda is installed for owner only; to use it as newcomer, run the installer again without %s\n" +
		"  ! if a terminal of owner does not find nadezhda, run:"
	for caller, tc := range map[string]struct{ dir, hint string }{
		"SUDO_USER=newcomer":                 {"my home/bin", fmt.Sprintf(onlyOwner, "sudo")},
		"DOAS_USER=newcomer":                 {"my home", fmt.Sprintf(onlyOwner, "doas")},
		"SUDO_USER=somebody":                 {"tools", "  ! if your terminal does not find nadezhda, run:"},
		"SHELL=/bin/tcsh SUDO_USER=somebody": {"tools", "  ! if your terminal does not find nadezhda, run:"},
		"SUDO_USER=owner":                    {"my home/bin", "  ! this terminal does not find nadezhda yet; open a new one, or run:"},
	} {
		t.Run(caller+" into "+tc.dir, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, strings.Fields(caller)...)
			dir := filepath.Join(m.root, tc.dir)
			out, err := m.install("--prefix", dir)
			if err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			want := "  nadezhda is ready.\n\n" + tc.hint + "\n\n      " + fmt.Sprintf(exportLine, dir) + "\n"
			if !strings.Contains(out, want) {
				t.Errorf("the output does not say\n%s\nbut\n%s", want, out)
			}
		})
	}

	t.Run("next to an older one", func(t *testing.T) {
		m := newMachine(t, workingBinary)
		m.command("nadezhda", "echo an older nadezhda")
		m.env = append(m.env, "SUDO_USER=newcomer")
		out, err := m.install("--prefix", filepath.Join(m.root, "tools"))
		want := "  ! if your terminal does not find nadezhda or still runs " + filepath.Join(m.bin, "nadezhda") + ", run:\n"
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("install: %v, want %q in:\n%s", err, want, out)
		}
	})
}

func TestInstallerNamesACopyThatTheCallerKeepsAfterSudo(t *testing.T) {
	for name, tc := range map[string]struct {
		env, copyIn, prefix string
		isNamed             bool
	}{
		"where nadezhda goes by default":            {"ID=0 SUDO_USER=newcomer", ".local/bin", "tools", true},
		"where other tools go by default":           {"ID=0 DOAS_USER=newcomer", ".nadezhda/bin", "tools", true},
		"in a folder that nobody looks at":          {"ID=0 SUDO_USER=newcomer", "bin", "tools", false},
		"that is the new one":                       {"ID=0 SUDO_USER=newcomer", ".local/bin", "newcomer/.local/bin", false},
		"of somebody whom the system does not know": {"ID=0 SUDO_USER=stranger", ".local/bin", "tools", false},
		"next to one for root only":                 {"ID=0 SUDO_USER=newcomer", ".local/bin", "my home/bin", false},
		"next to one for another user":              {"ID=1002 SUDO_USER=newcomer", ".local/bin", "tools", false},
		"without sudo":                              {"ID=0", ".local/bin", "tools", false},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, strings.Fields(tc.env)...)
			older := filepath.Join(m.root, "newcomer", tc.copyIn, "nadezhda")
			if err := os.MkdirAll(filepath.Dir(older), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(older, []byte("#!/bin/sh\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := m.install("--prefix", filepath.Join(m.root, tc.prefix))
			hint := "  nadezhda is ready.\n\n  ! if your terminal still runs " + older + ", delete that file\n"
			if err != nil || strings.Contains(out, hint) != tc.isNamed || strings.Contains(out, "delete that file") != tc.isNamed {
				t.Errorf("install: %v, named = %v, want %v:\n%s", err, !tc.isNamed, tc.isNamed, out)
			}
		})
	}
}

func TestInstallerAsksToBeRunByTheOwnerOfTheFolder(t *testing.T) {
	const keptHome, newFolder = "HOME=" + ofSomebodyElse, ofSomebodyElse + "/new"
	const without = "run this as %s, without %s; it asks for the rights of root where it needs them"
	skipAsRoot(t)
	owner := ownerOf(t, ofSomebodyElse)
	for _, tc := range []struct {
		env, message string
		args         []string
	}{
		{keptHome + " SUDO_USER=newcomer", fmt.Sprintf(without, "newcomer", "sudo"), nil},
		{keptHome + " DOAS_USER=newcomer", fmt.Sprintf(without, "newcomer", "doas"), nil},
		{keptHome + " SUDO_USER=newcomer", fmt.Sprintf(without, "newcomer", "sudo"), []string{"--prefix=~"}},
		{"ID=0 SUDO_USER=" + owner, fmt.Sprintf(without, owner, "sudo"), []string{"--prefix", newFolder}},
	} {
		t.Run(fmt.Sprint(tc.env, tc.args), func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, strings.Fields(tc.env)...)
			out, err := m.install(tc.args...)
			if want := "  x " + tc.message + "\nx install failed\n"; out != want {
				t.Errorf("the output is\n%s\nwant\n%s", out, want)
			}
			m.expectNothingInstalled(out, err)
		})
	}

	t.Run("a link to the folder", func(t *testing.T) {
		m := newMachine(t, workingBinary)
		m.env = append(m.env, "ID=0", "SUDO_USER=newcomer")
		link := filepath.Join(m.root, "link")
		if err := os.Symlink(ofSomebodyElse, link); err != nil {
			t.Fatal(err)
		}
		out, err := m.install("--prefix", link)
		if want := link + " belongs to " + owner + "; run this with "; !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
		m.expectNothingInstalled(out, err)
	})
}

func ownerOf(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := user.LookupId(strconv.FormatUint(uint64(info.Sys().(*syscall.Stat_t).Uid), 10))
	if err != nil {
		t.Fatal(err)
	}
	return owner.Username
}

func TestInstallerAsRootKeepsAFolderOfSomebodyElseOffItsOwnPATH(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.env = append(m.env, "ID=0")
	tools := filepath.Join(m.root, "tools")
	line := fmt.Sprintf(exportLine, tools) + "\n"
	out, err := m.install("--prefix", tools)
	if os.Geteuid() == 0 {
		if got := m.read(".bashrc"); err != nil || !strings.Contains(got, line) {
			t.Errorf("install: %v, .bashrc = %q, want a folder in it that only root can change", err, got)
		}
		return
	}
	want := "  ! this terminal does not find nadezhda yet; add " + tools + " to the PATH of whoever uses it, or run:\n\n      " + line
	if err != nil || !strings.Contains(out, want) {
		t.Errorf("install: %v, want %q in:\n%s", err, want, out)
	}
	if got := m.read(".bashrc") + m.read(".profile"); got != "" {
		t.Errorf("root has %q in its startup files, want nothing", got)
	}

	m.runInsteadOfInstalling(keepsHome, "others_can_change() { return 1; }\nwire_path", "--prefix", "/opt/tools")
	if got := m.read(".bashrc"); !strings.Contains(got, fmt.Sprintf(exportLine, "/opt/tools")) {
		t.Errorf(".bashrc = %q, want a folder of root in it", got)
	}
}

func homeOfWhoeverRunsThis(t *testing.T) string {
	t.Helper()
	home, err := exec.CommandContext(t.Context(), "bash", "-c", "unset HOME; echo ~").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(home))
}

func TestInstallerFindsTheHomeWhereNothingNamesIt(t *testing.T) {
	const showFolders = `
echo "$CACHE_DIR"
echo "$INSTALL_DIR"
/usr/bin/env | grep ^HOME=`
	home := homeOfWhoeverRunsThis(t)
	for name, before := range map[string]string{"not set": "unset HOME", "empty": "export HOME="} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			want := home + "/.cache\n" + home + "/.local/bin\nHOME=" + home + "\n"
			if got := m.runInsteadOfInstalling(before, showFolders); got != want {
				t.Errorf("the installer uses\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestInstallerUsesNoFolderThatSudoKept(t *testing.T) {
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
		"sudo kept the home":                       {sudo, ofSomebodyElse, ofSomebodyElse, realHome, false},
		"doas kept the home":                       {doas, ofSomebodyElse, ofSomebodyElse, realHome, false},
		"sudo kept the other folders":              {sudo, mine, ofSomebodyElse, mine, false},
		"sudo kept folders that are not there yet": {sudo, mine, ofSomebodyElse + "/new", mine, false},
		"sudo kept what everybody may write to":    {sudo, mine, "/var/tmp", mine, false},
		"su kept the other folders":                {"ID=0", mine, ofSomebodyElse, mine, false},
		"root has a home of somebody else":         {"ID=0", ofSomebodyElse, ofSomebodyElse, ofSomebodyElse, false},
		"the folders are mine":                     {sudo, mine, mine, mine, true},
		"the folders would be mine":                {sudo, mine, mine + "/new", mine, true},
		"there was no sudo":                        {"ID=1000", ofSomebodyElse, ofSomebodyElse, ofSomebodyElse, true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, "HOME="+tc.home, tc.env)
			for _, variable := range []string{"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR", "GOPATH", "GOMODCACHE", "GOCACHE"} {
				m.env = append(m.env, variable+"="+tc.folder)
			}
			want := []string{tc.expectedHome + "/.cache", tc.expectedHome + "/.config", "HOME=" + tc.expectedHome}
			if tc.staysInUse {
				want = []string{
					tc.folder, tc.folder, "GOCACHE=" + tc.folder, "GOMODCACHE=" + tc.folder, "GOPATH=" + tc.folder,
					"HOME=" + tc.expectedHome, "XDG_CACHE_HOME=" + tc.folder, "XDG_CONFIG_HOME=" + tc.folder, "ZDOTDIR=" + tc.folder,
				}
			}
			out := m.runInsteadOfInstalling("", showFolders, "--prefix", "/new/tools")
			if got := strings.Split(strings.TrimSpace(out), "\n"); !slices.Equal(got, want) {
				t.Errorf("the installer uses\n%q\nwant\n%q", got, want)
			}
		})
	}
}

func TestInstallerLetsEverybodyRunWhatRootInstallsForThem(t *testing.T) {
	for _, tc := range []struct {
		id, dir string
		want    os.FileMode
	}{
		{"0", "new/bin", 0o755},
		{"0", "my home/new/bin", 0o700},
		{"1000", "new/bin", 0o700},
	} {
		t.Run(tc.id+" into "+tc.dir, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.startEveryBashWith(keepsHome + "\numask 077")
			m.env = append(m.env, "ID="+tc.id, "SUDO_USER=newcomer")
			dir := filepath.Join(m.root, tc.dir)
			out, err := m.install("--prefix", dir)
			if err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			for path, want := range map[string]os.FileMode{filepath.Dir(dir): tc.want, dir: tc.want, filepath.Join(dir, "nadezhda"): 0o755} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != want {
					t.Errorf("%s has the mode %v, want %v", path, got, want)
				}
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

func TestInstallerIsQuietAboutAPATHThatAlreadyWorks(t *testing.T) {
	m := newMachine(t, workingBinary)
	prefix := filepath.Join(m.home, "tools")
	m.env = append(m.env, "PATH="+m.bin+":"+prefix)
	out, err := m.install("--prefix", prefix+"/")
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if strings.Contains(out, "  ! ") || strings.Contains(out, "export PATH=") || m.read(".bashrc") != "" {
		t.Errorf("the command already works in this terminal:\n%s\n.bashrc = %q", out, m.read(".bashrc"))
	}
	if out, err := m.shell("nadezhda version"); err != nil {
		t.Errorf("nadezhda version: %v\n%s", err, out)
	}
}

func TestPrefixWorksFromEveryDirectory(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T) machine{
		"release": func(t *testing.T) machine { return newMachine(t, workingBinary) },
		"source":  newMachineWithoutRelease,
	} {
		for _, tc := range []struct {
			args []string
			dir  string
		}{
			{[]string{"--prefix", "my tools"}, "my tools"},
			{[]string{"--prefix=my tools"}, "my tools"},
			{[]string{"--prefix=~/my tools"}, "my tools"},
			{[]string{"--prefix=~"}, ""},
		} {
			t.Run(name+" "+strings.Join(tc.args, " "), func(t *testing.T) {
				m := prepare(t)
				if out, err := m.install(tc.args...); err != nil {
					t.Fatalf("install: %v\n%s", err, out)
				}
				if out, err := m.shell(". ~/.bashrc\ncd /\nnadezhda version"); err != nil {
					t.Errorf("in a new terminal: %v\n%s", err, out)
				}
				if _, err := os.Stat(filepath.Join(m.home, tc.dir, "nadezhda")); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

func TestPrefixCanBeTheRootDirectory(t *testing.T) {
	m := newMachine(t, workingBinary)
	if got := m.runInsteadOfInstalling("", `echo "$INSTALL_DIR"`, "--prefix", "/"); got != "/\n" {
		t.Errorf("the installer installs into %q, want /", got)
	}
}

func TestInstallerDoesNothingWithAnOptionItCannotUse(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		message string
	}{
		{[]string{"--prefix"}, "--prefix needs a directory"},
		{[]string{"--prefix", ""}, "--prefix needs a directory"},
		{[]string{"--prefix="}, "--prefix needs a directory"},
		{[]string{"--no-such-option"}, "unknown option: --no-such-option"},
		{[]string{"--help"}, "--prefix DIR"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			m := newMachine(t, workingBinary)
			out, err := m.install(tc.args...)
			if help := tc.args[0] == "--help"; help != (err == nil) || !strings.Contains(out, tc.message) {
				t.Errorf("exit = %v, want %q in the output:\n%s", err, tc.message, out)
			}
			if files, err := os.ReadDir(m.home); err != nil || len(files) != 1 || m.read(".bashrc") != "" {
				t.Errorf("%v, the home directory has %v and %q in .bashrc, want an empty .bashrc and nothing else", err, files, m.read(".bashrc"))
			}
		})
	}
}

func TestInstallerExtendsTheFilesThatBashReads(t *testing.T) {
	const mine = "export EDITOR=vim\n"
	for _, tc := range []struct{ existing, extended string }{
		{".bash_profile .bash_login .profile", ".bashrc .bash_profile"},
		{".bash_login .profile", ".bashrc .bash_login"},
		{".profile", ".bashrc .profile"},
		{"", ".bashrc .profile"},
	} {
		t.Run("with "+tc.existing, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			for name := range strings.FieldsSeq(tc.existing) {
				m.write(name, mine)
			}
			if out, err := m.install(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			for _, name := range []string{".bashrc", ".bash_profile", ".bash_login", ".profile"} {
				content := m.read(name)
				if strings.Contains(tc.existing, name) != strings.HasPrefix(content, mine) {
					t.Errorf("%s has lost its own lines: %q", name, content)
				}
				if strings.Contains(tc.extended, name) != strings.Contains(content, "export PATH=") {
					t.Errorf("%s = %q, want the PATH line in %s", name, content, tc.extended)
				}
			}
			for _, option := range []string{"-ic", "-lc"} {
				if out, err := m.shell(`bash "$1" "nadezhda version"`, option); err != nil {
					t.Errorf("bash %s: %v\n%s", option, err, out)
				}
			}
		})
	}
}

func TestInstallerLeavesALoginAloneThatReadsBashrc(t *testing.T) {
	const mine = "if [ -f ~/.bashrc ]; then . ~/.bashrc; fi\n"
	m := newMachine(t, workingBinary)
	m.write(".profile", mine)
	if out, err := m.install(); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if got := m.read(".profile"); got != mine {
		t.Errorf(".profile = %q, want it as it was", got)
	}
	if out, err := m.shell(`bash -lc "nadezhda version"`); err != nil {
		t.Errorf("after a new login: %v\n%s", err, out)
	}
}

func TestInstallerAddsItsPATHLineExactlyOnce(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.write(".bashrc", "alias news='"+filepath.Join(m.home, ".local", "bin", "nadezhda")+"'\n")
	for range 2 {
		if out, err := m.install(); err != nil {
			t.Fatalf("install: %v\n%s", err, out)
		}
		if out, err := m.shell(". ~/.bashrc\nnadezhda version"); err != nil {
			t.Errorf("in a new terminal: %v\n%s", err, out)
		}
	}
	if got := strings.Count(m.read(".bashrc"), "export PATH="); got != 1 {
		t.Errorf("after two installations .bashrc has %d PATH lines:\n%s", got, m.read(".bashrc"))
	}
}

func TestInstallerStopsWhenAToolTakesTheCtrlCForItself(t *testing.T) {
	letProgramsReceiveSignals(t)
	for moment, tc := range map[string]struct {
		prepare               func(*testing.T) machine
		missing, step, tooFar string
	}{
		"before curl is installed": {newMachineWithoutRelease, "curl", "update", "apt-get install"},
		"while curl is installed":  {newMachineWithoutRelease, "curl", "install", "Building from source"},
		"while tar is installed":   {newMachineWithRelease, "tar", "install", "Building from source"},
		"before git is installed":  {newMachineWithoutRelease, "git", "update", "apt-get install"},
		"while git is installed":   {newMachineWithoutRelease, "git", "install", "cloning"},
		"while nadezhda is built":  {newMachineWithoutRelease, "", "build", "installed "},
	} {
		t.Run(moment, func(t *testing.T) {
			m := tc.prepare(t)
			if tc.missing != "" {
				m.offerAsPackage(tc.missing, "apt-get")
			}
			m.env = append(m.env, "CTRL_C="+tc.step)
			out, err := m.install()
			if exitCode(err) != statusOf["INT"] || strings.Contains(out, tc.tooFar) {
				t.Errorf("exit = %v, want %d and no %q in:\n%s", err, statusOf["INT"], tc.tooFar, out)
			}
			m.expectNothingInstalled(out, err)
		})
	}
}

func letProgramsReceiveSignals(t *testing.T) {
	t.Helper()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(signals) })
}

func exitCode(err error) int {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return 0
	}
	return exit.ExitCode()
}

func TestInstallerCleansUpEvenWhenItIsStoppedTwice(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.command("rm", `kill $$; PATH=/usr/bin:/bin; exec rm "$@"`)
	if out, err := m.install(); err != nil {
		t.Errorf("install: %v\n%s", err, out)
	}
}

func TestInstallerCleansUpWhenTheSameSignalComesTwiceInARow(t *testing.T) {
	letProgramsReceiveSignals(t)
	for name, status := range statusOf {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.startEveryBashWith(twoSignals)
			m.env = append(m.env, "SIGNAL="+name)
			out, err := m.install()
			if exitCode(err) != status {
				t.Errorf("exit = %v, want %d:\n%s", err, status, out)
			}
			m.expectNothingInstalled(out, err)
		})
	}
}

func TestInstallerWorksWithTheToolsThatAreThere(t *testing.T) {
	for name, prepare := range map[string]func(*machine){
		"a curl that may not open files itself":        func(m *machine) { m.env = append(m.env, "IS_A_SNAP=yes") },
		"a curl that ends each answer with a new line": func(m *machine) { m.env = append(m.env, "WRITE_OUT=\n") },
		"wget instead of curl":                         func(m *machine) { m.replaceTool("curl", "wget", `[ "$1" = -qO ] && exec "%s" "$3" > "$2"`) },
		"shasum instead of sha256sum":                  func(m *machine) { m.replaceTool("sha256sum", "shasum", `[ "$1 $2" = "-a 256" ] && exec "%s" "$3"`) },
		"curl in a package next to a broken one":       func(m *machine) { m.offerNextToABrokenPackage("curl") },
		"tar in a package next to a broken one":        func(m *machine) { m.offerNextToABrokenPackage("tar") },
		"gzip in a package next to a broken one":       func(m *machine) { m.offerNextToABrokenPackage("gzip") },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			prepare(&m)
			if out, err := m.install(); err != nil || !strings.Contains(out, "downloaded the prebuilt v9.9.9") {
				t.Errorf("install: %v, want the release:\n%s", err, out)
			}

			m = newMachineWithoutRelease(t)
			m.uninstall("go")
			m.offerGo(correctChecksum)
			m.env = append(m.env, "NADEZHDA_PREBUILT=0")
			prepare(&m)
			if out, err := m.install(); err != nil || !strings.Contains(out, "go1.26.5, checksum verified") {
				t.Errorf("install: %v, want a build with a Go of its own:\n%s", err, out)
			}
		})
	}
}

func TestInstallerSaysWhichToolsItCannotInstall(t *testing.T) {
	const noArchive, noTar = "no tar or gzip to unpack the release", "could not install tar and gzip; install them then re-run"
	for tool, tc := range map[string]struct{ release, source string }{
		"curl": {"no curl or wget to download a release", "need curl or wget"},
		"tar":  {noArchive, noTar},
		"gzip": {noArchive, noTar},
		"git":  {"", "could not install git; install it then re-run"},
	} {
		t.Run(tool, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.uninstall("go")
			m.downloads(damagedRelease)
			m.offerAsPackage(tool, "dnf")
			m.env = append(m.env, "PACKAGES_ARE_GONE=yes")
			out, err := m.install()
			for _, want := range []string{tc.release, "  x " + tc.source + "\nx install failed\n"} {
				if !strings.Contains(out, want) {
					t.Errorf("the output does not say %q:\n%s", want, out)
				}
			}
			m.expectNothingInstalled(out, err)
		})
	}
}

func TestInstallerBuildsWhereNothingCanDownload(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.uninstall("curl")
	out, err := m.install()
	if err != nil || !strings.Contains(out, "no curl or wget to download a release; will build from source") {
		t.Errorf("install: %v\n%s", err, out)
	}
}

func TestInstallerBuildsWhenTheReleaseIsDamaged(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.downloads(damagedRelease)
	if out, err := m.install(); err != nil || !strings.Contains(out, "built with CGO_ENABLED=0") {
		t.Errorf("install: %v\n%s", err, out)
	}
}

func TestInstallerKnowsTheSystemItRunsOn(t *testing.T) {
	for system, want := range map[string]string{
		"Linux x86_64": "linux-amd64", "Linux aarch64": "linux-arm64", "Darwin x86_64": "darwin-amd64", "Darwin arm64": "darwin-arm64",
	} {
		t.Run(system, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, "SYSTEM="+system)
			if got := m.runInsteadOfInstalling("", `echo "$OS-$ARCH"`); got != want+"\n" {
				t.Errorf("the installer looks for %q, want %q", got, want)
			}
		})
	}

	const useWSL = "Windows unsupported. Use WSL, or: go install github.com/CarterPerez-dev/nadezhda/cmd/nadezhda@latest"
	for system, message := range map[string]string{
		"FreeBSD amd64": "unsupported OS: FreeBSD", "Linux riscv64": "unsupported arch: riscv64",
		"MINGW64_NT x86_64": useWSL, "CYGWIN_NT-10 amd64": useWSL,
	} {
		t.Run(system, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			m.env = append(m.env, "SYSTEM="+system)
			out, err := m.install()
			if want := "  x " + message + "\nx install failed\n"; out != want {
				t.Errorf("the output is\n%s\nwant\n%s", out, want)
			}
			m.expectNothingInstalled(out, err)
		})
	}
}

func TestSourceBuildIgnoresTheGoSettingsOfTheUser(t *testing.T) {
	for name, prepare := range map[string]func(m machine){
		"with a Go that can build": func(machine) {},
		"with a Go that is old": func(m machine) {
			m.command("go", "echo go1.20.14")
			m.offerGo(correctChecksum)
		},
	} {
		for _, setting := range []string{
			"GOROOT=broken", "GOTOOLCHAIN=broken", "GO111MODULE=broken", "GOWORK=broken", "GOFLAGS=-mod=vendor",
			"GOEXPERIMENT=broken", "GOTMPDIR=broken", "GOOS=windows", "GOARCH=arm64", "GOAMD64=broken", "GOARM64=broken",
		} {
			t.Run(setting+" "+name, func(t *testing.T) {
				m := newMachineWithoutRelease(t)
				prepare(m)
				m.env = append(m.env, setting)
				if out, err := m.install(); err != nil {
					t.Errorf("install: %v\n%s", err, out)
				}
			})
		}
	}
}

func TestSourceBuildIsStatic(t *testing.T) {
	m := newMachineWithoutRelease(t)
	out, err := m.install()
	for _, want := range []string{"GitHub did not name a release; will build from source", "built with CGO_ENABLED=0"} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("install: %v, want %q in:\n%s", err, want, out)
		}
	}
}

func TestSourceBuildIsThereOnRequest(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.downloads("\n    *) : > ~/asked-for-a-release; exit 22 ;;")
	asked := filepath.Join(m.home, "asked-for-a-release")
	if out, err := m.install(); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if err := os.Remove(asked); err != nil {
		t.Fatalf("without the request the installer has not asked for a release: %v", err)
	}

	m.env = append(m.env, "NADEZHDA_PREBUILT=0")
	if out, err := m.install(); err != nil || !strings.Contains(out, "built with CGO_ENABLED=0") {
		t.Errorf("install: %v\n%s", err, out)
	}
	if _, err := os.Stat(asked); err == nil {
		t.Error("the installer has asked for a release")
	}
}

func TestSourceBuildInstallsGitFirst(t *testing.T) {
	const wanted = " git ca-certificates\n"
	for manager, tc := range map[string]struct{ asRoot, calls string }{
		"apt-get": {"sudo", "sudo apt-get update -y\napt-get update -y\nsudo apt-get install -y --no-install-recommends git ca-certificates\n" +
			"apt-get install -y --no-install-recommends" + wanted},
		"dnf":    {"sudo", "sudo dnf install -y" + wanted + "dnf install -y" + wanted},
		"zypper": {"sudo", "sudo zypper install -y" + wanted + "zypper install -y" + wanted},
		"apk":    {"doas", "doas apk add" + wanted + "apk add" + wanted},
		"brew":   {"sudo", "brew install" + wanted},
	} {
		t.Run("with "+manager, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.offerAsPackage("git", manager)
			m.command(tc.asRoot, `echo "`+tc.asRoot+` $*"; exec "$@"`)
			out, err := m.install()
			if err != nil || !strings.Contains(out, "  ! git missing, installing it\n"+tc.calls) || !strings.Contains(out, "cloning") {
				t.Errorf("install: %v, want %q and a clone in:\n%s", err, tc.calls, out)
			}
		})
	}

	t.Run("without a package manager that it knows", func(t *testing.T) {
		m := newMachineWithoutRelease(t)
		m.uninstall("git")
		out, err := m.install()
		want := "  x no known package manager. Install manually: git ca-certificates\nx install failed\n"
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
		m.expectNothingInstalled(out, err)
	})
}

func TestSourceBuildInstallsGitOnASystemWithProblems(t *testing.T) {
	for problem, want := range map[string]string{
		"UPDATE_EXITS_WITH=100": "  ! apt update had errors; continuing\n", "INSTALL_EXITS_WITH=100": "  ! git missing, installing it\n",
	} {
		t.Run(problem, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.offerAsPackage("git", "apt-get")
			m.env = append(m.env, problem)
			if out, err := m.install(); err != nil || !strings.Contains(out, want) {
				t.Errorf("install: %v, want %q in:\n%s", err, want, out)
			}
		})
	}
}

func TestSourceBuildUpdatesAnArchOnlyIfItHasNoPackageLists(t *testing.T) {
	const advice = "  ! if the package lists are too old, update your system first: sudo pacman -Syu\nfailed\n"
	for name, tc := range map[string]struct{ lists, env, call, message string }{
		"a container without them": {"false", "", "-Syu", ""},
		"a system that has them":   {"true", "", "-S", ""},
		"lists that are too old":   {"true", "PACKAGES_ARE_GONE=yes", "-S", advice},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.offerAsPackage("git", "pacman")
			m.command("sudo", `exec "$@"`)
			m.env = append(m.env, tc.env)
			want := "pacman " + tc.call + " --needed --noconfirm git\n" + tc.message
			if got := m.runInsteadOfInstalling("", "compgen() { "+tc.lists+"; }\npkg_install git || echo failed"); got != want {
				t.Errorf("the output is\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestSourceBuildRefusesARepositoryWithoutTheProject(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.env = append(m.env, "CLONED=something-else")
	out, err := m.install()
	want := "  x https://github.com/CarterPerez-dev/nadezhda.git has no module github.com/CarterPerez-dev/nadezhda\n"
	if !strings.Contains(out, want) {
		t.Errorf("the output does not say %q:\n%s", want, out)
	}
	m.expectNothingInstalled(out, err)
	if _, err := os.Stat(filepath.Join(m.home, ".cache", "nadezhda-src")); err == nil {
		t.Error("the next run would take this clone for the project")
	}
}

func TestSourceBuildStartsOverAfterAnInterruptedClone(t *testing.T) {
	m := newMachineWithoutRelease(t)
	interrupted := m
	interrupted.env = append(slices.Clone(m.env), "INTERRUPTED=yes")
	interrupted.expectNothingInstalled(interrupted.install())
	if out, err := m.install(); err != nil {
		t.Errorf("the next install: %v\n%s", err, out)
	}
}

func TestSourceBuildUsesAnotherCacheFolder(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.env = append(m.env, "XDG_CACHE_HOME=my cache")
	if out, err := m.install(); err != nil {
		t.Errorf("install: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(m.home, "my cache", "nadezhda-src")); err != nil {
		t.Error(err)
	}
}

func TestSourceBuildClonesTheFilesWithTheirOwnLineEnds(t *testing.T) {
	m := newMachineWithoutRelease(t)
	if out, err := m.install(); err != nil {
		t.Errorf("install: %v\n%s", err, out)
	}
	if got := m.read(".cache/nadezhda-src/go.mod"); got == "" || strings.Contains(got, "\r") {
		t.Errorf("go.mod = %q, want it as it is in the repository", got)
	}
}

func TestSourceBuildUpdatesTheCloneThatIsThere(t *testing.T) {
	for name, end := range map[string]string{"line ends of Linux": "\n", "line ends of Windows": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.write(".cache/nadezhda-src/go.mod", "module github.com/CarterPerez-dev/nadezhda"+end)
			m.write(".cache/nadezhda-src/cmd/nadezhda/mine.go", "package main\n")
			out, err := m.install()
			if err != nil || m.read(".cache/nadezhda-src/pulled") == "" || strings.Contains(out, "cloning") {
				t.Errorf("install: %v, want an update of the clone in:\n%s", err, out)
			}
			if m.read(".cache/nadezhda-src/cmd/nadezhda/mine.go") == "" {
				t.Error("the file that the user has added is gone")
			}
			m.env = append(m.env, "OFFLINE=yes")
			if out, err := m.install(); err != nil || !strings.Contains(out, "pull failed; using existing clone") {
				t.Errorf("install: %v, want one with the clone as it is:\n%s", err, out)
			}
		})
	}
}

func TestSourceBuildKeepsACloneThatItReplaces(t *testing.T) {
	const mine = "module my-nadezhda\n"
	m := newMachineWithoutRelease(t)
	m.write(".cache/nadezhda-src/go.mod", mine)
	interrupted := m
	interrupted.env = append(slices.Clone(m.env), "INTERRUPTED=yes")
	interrupted.expectNothingInstalled(interrupted.install())
	if got := m.read(".cache/nadezhda-src/go.mod"); got != mine {
		t.Errorf("go.mod = %q after a clone that failed, want it left alone", got)
	}

	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	clone := filepath.Join(m.home, ".cache", "nadezhda-src")
	kept, err := filepath.Glob(clone + ".[0-9]*")
	if err != nil || len(kept) != 1 || !regexp.MustCompile(`\.\d{8}-\d{6}$`).MatchString(kept[0]) {
		t.Fatalf("%v, kept %q, want one folder with the date and the time in its name", err, kept)
	}
	want := "  ! " + clone + " is incomplete or was changed. It is kept as " + kept[0] + ", and a new clone takes its place\n"
	if !strings.Contains(out, want) {
		t.Errorf("the output does not say %q:\n%s", want, out)
	}
	if got, err := os.ReadFile(filepath.Join(kept[0], "go.mod")); err != nil || string(got) != mine {
		t.Errorf("%v, the kept go.mod = %q, want %q", err, got, mine)
	}
}

func TestSourceBuildPrintsHowToUseTheRecipes(t *testing.T) {
	recipes := regexp.MustCompile(`(?m)^ +dev commands: +(.+)$`)
	m := newMachineWithoutRelease(t)
	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	command := recipes.FindStringSubmatch(out)
	if command == nil {
		t.Fatalf("no dev commands in:\n%s", out)
	}
	want := "just in " + filepath.Join(m.home, ".cache", "nadezhda-src") + "\n"
	if got, err := m.shell(command[1]); err != nil || got != want {
		t.Errorf("%s: %v\n%swant %s", command[1], err, got, want)
	}

	afterSudo := m
	afterSudo.env = append(slices.Clone(m.env), "SUDO_USER=newcomer", "ID=0")
	if out, err := afterSudo.install(); err != nil || recipes.MatchString(out) {
		t.Errorf("install: %v, want no folder that newcomer cannot open:\n%s", err, out)
	}
	mine, err := filepath.Abs("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := afterSudo.shell(`bash "$1"`, mine); err != nil || !recipes.MatchString(out) {
		t.Errorf("install: %v, want the recipes in the clone of newcomer:\n%s", err, out)
	}
	for whose, env := range map[string][]string{
		"the user that newcomer has become": {"SUDO_USER=newcomer"},
		"root":                              {"ID=0"},
		"root, who has typed sudo":          {"ID=0", "SUDO_USER=owner"},
	} {
		own := m
		own.env = append(slices.Clone(m.env), env...)
		if out, err := own.install(); err != nil || !recipes.MatchString(out) {
			t.Errorf("install: %v, want the recipes in the clone of %s:\n%s", err, whose, out)
		}
	}

	m.command("just", "exit 1")
	if out, err := m.install(); err != nil || recipes.MatchString(out) {
		t.Errorf("install: %v, want no recipes that this just cannot read:\n%s", err, out)
	}

	m = newMachineWithoutRelease(t)
	m.uninstall("go")
	m.offerGo(correctChecksum)
	if out, err := m.install(); err != nil || recipes.MatchString(out) {
		t.Errorf("install: %v, want no recipes that need the Go that is deleted:\n%s", err, out)
	}
}

func correctChecksum(archive []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(archive))
}

func (m machine) offerGo(checksum func(archive []byte) string) {
	m.t.Helper()
	path := m.pack("go/bin/go", workingGo)
	archive, err := os.ReadFile(path)
	if err != nil {
		m.t.Fatal(err)
	}
	m.downloads(`
    https://go.dev/VERSION*) printf 'go1.26.5\ntime 2026-01-01T00:00:00Z\n' ;;
    https://dl.google.com/go/go1.26.5.linux-amd64.tar.gz) cat "` + path + `" ;;
    https://dl.google.com/go/go1.26.5.linux-amd64.tar.gz.sha256) printf %s ` + checksum(archive) + ` ;;`)
}

func TestSourceBuildDownloadsGoOnlyForItself(t *testing.T) {
	const mine = "the toolchain of the user"
	for name, prepare := range map[string]func(m machine){
		"without Go":                 func(m machine) { m.uninstall("go") },
		"with a Go that is old":      func(m machine) { m.command("go", "echo go1.20.14") },
		"with a Go that is very old": func(m machine) { m.command("go", "echo go1.9.7") },
		"with a Go that crashes":     func(m machine) { m.command("go", "exit 2") },
		"with a Go that cannot build": func(m machine) {
			m.command("go", `[ "$1" = env ] && echo go1.26.5`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			prepare(m)
			m.write(".local/go/VERSION", mine)
			m.offerGo(correctChecksum)
			m.env = append(m.env, "GOMODCACHE="+filepath.Join(m.home, "modules"))
			out, err := m.install()
			if err != nil || !strings.Contains(out, "built with CGO_ENABLED=0") {
				t.Errorf("install: %v\n%s", err, out)
			}
			if got := m.read(".local/go/VERSION"); got != mine {
				t.Errorf("~/.local/go/VERSION = %q, want the user's Go left alone", got)
			}
			if got, want := m.list("."), []string{".bashrc", ".cache", ".local", ".profile"}; !slices.Equal(got, want) {
				t.Errorf("the home directory has %q, want %q", got, want)
			}
			if got, want := m.list(".cache"), []string{"nadezhda-src"}; !slices.Equal(got, want) {
				t.Errorf("~/.cache has %q, want %q", got, want)
			}
		})
	}
}

func TestSourceBuildGivesUpWhenItsOwnGoCannotBuildEither(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.offerGo(correctChecksum)
	m.env = append(m.env, "CANNOT_BUILD=yes")
	out, err := m.install()
	for _, want := range []string{
		"  ! the build with your Go failed; trying again with one for this build only\n", "  x the build failed\nx install failed\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	m.expectNothingInstalled(out, err)
}

func TestSourceBuildRefusesAGoThatDoesNotMatchItsChecksum(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.uninstall("go")
	m.offerGo(func([]byte) string { return correctChecksum([]byte("another archive")) })
	out, err := m.install()
	if !strings.Contains(out, "go1.26.5.linux-amd64.tar.gz does not match its checksum") {
		t.Errorf("the output does not say why the archive was refused:\n%s", out)
	}
	m.expectNothingInstalled(out, err)
}

func TestSourceBuildUsesOnlyItsOwnCheckout(t *testing.T) {
	for _, tc := range []struct {
		name, module string
		clones       bool
	}{
		{"another Go project", "module example.com/shop", true},
		{"a fork under another name", "module github.com/CarterPerez-dev/nadezhda-tools", true},
		{"a nadezhda checkout", "module github.com/CarterPerez-dev/nadezhda", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			if err := os.WriteFile(filepath.Join(m.home, "go.mod"), []byte(tc.module+"\n\ngo 1.26\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if !tc.clones {
				if err := os.MkdirAll(filepath.Join(m.home, "cmd", "nadezhda"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			out, err := m.install()
			if err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			if cloned := strings.Contains(out, "cloning"); cloned != tc.clones {
				t.Errorf("cloned = %v, want %v\n%s", cloned, tc.clones, out)
			}
		})
	}
}

func TestSourceBuildTakesTheCheckoutOfTheInstaller(t *testing.T) {
	project, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for name, command := range map[string]string{
		"started from outside": "bash clone/install.sh",
		"piped into bash":      "cd clone; bash -s < install.sh",
		"started as a copy":    `cp clone/install.sh .; cd clone; bash "$OLDPWD/install.sh"`,
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			m.env = append(m.env, "CDPATH=.")
			if err := os.Symlink(project, filepath.Join(m.home, "clone")); err != nil {
				t.Fatal(err)
			}
			out, err := m.shell(command)
			if err != nil || strings.Contains(out, "cloning") {
				t.Errorf("install: %v, want no clone from GitHub\n%s", err, out)
			}
		})
	}
}

func TestSourceBuildClonesWhereItCannotOpenTheCloneItIsIn(t *testing.T) {
	skipAsRoot(t)
	project, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	m := newMachineWithoutRelease(t)
	out, err := m.shell(`mkdir -p private/clone; cd private/clone
cp "$1/install.sh" "$1/go.mod" .
chmod 0 ..; bash ./install.sh; status=$?
chmod 700 ..; exit $status`, project)
	if err != nil || !strings.Contains(out, "cloning") {
		t.Errorf("install: %v, want a clone that this user can open\n%s", err, out)
	}
}

func TestInstallerFailsWhenItCannotPutTheBinaryInPlace(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.write("file", "")
	out, err := m.install("--prefix", "file")
	want := "cannot write to " + filepath.Join(m.home, "file") + "; choose another directory with --prefix"
	if !strings.Contains(out, want) || strings.Contains(out, "downloaded") {
		t.Errorf("want %q and no download in:\n%s", want, out)
	}
	m.expectNothingInstalled(out, err)
}

func TestInstallerSaysAtOnceWhoCanWriteToADirectory(t *testing.T) {
	const advice = " belongs to %s; run this %s or choose another directory with --prefix"
	const nobody = " belongs to somebody without a name on this system; choose another directory with --prefix"
	for name, tc := range map[string]struct{ owner, tool, env, message string }{
		"root, with sudo":                       {"root", "sudo", "", fmt.Sprintf(advice, "root", "with sudo")},
		"root, with doas":                       {"root", "doas", "", fmt.Sprintf(advice, "root", "with doas")},
		"root, without either":                  {"root", "", "", fmt.Sprintf(advice, "root", "as root")},
		"another user, with sudo":               {"deploy", "sudo", "", fmt.Sprintf(advice, "deploy", "with sudo -u deploy")},
		"another user, without sudo":            {"deploy", "", "", fmt.Sprintf(advice, "deploy", "as deploy")},
		"another user, through sudo":            {"deploy", "", "ID=0 SUDO_USER=newcomer", fmt.Sprintf(advice, "deploy", "with sudo -u deploy")},
		"another user, through doas":            {"deploy", "", "ID=0 DOAS_USER=newcomer", fmt.Sprintf(advice, "deploy", "with doas -u deploy")},
		"somebody without a name":               {"UNKNOWN", "sudo", "", nobody},
		"somebody without a name, through sudo": {"UNKNOWN", "sudo", "ID=0 SUDO_USER=newcomer", nobody},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			theirs := filepath.Join(m.root, "theirs")
			m.leaveToSomebodyElse(tc.owner, theirs)
			m.env = append(m.env, strings.Fields(tc.env)...)
			if tc.tool != "" {
				m.command(tc.tool, `exec "$@"`)
			}
			out, err := m.install("--prefix", theirs+"/new")
			want := "  x " + theirs + "/new" + tc.message + "\nx install failed\n"
			if !strings.Contains(out, want) || strings.Contains(out, "downloaded") {
				t.Errorf("want %q and no download in:\n%s", want, out)
			}
			if got := m.list("."); !slices.Equal(got, []string{".bashrc"}) {
				t.Errorf("the home directory has %q, want nothing new", got)
			}
			m.expectNothingInstalled(out, err)
		})
	}
}

func TestInstallerSaysWhichFoldersOfTheHomeItNeedsBack(t *testing.T) {
	for name, tc := range map[string]struct{ owner, whose, tool, theirs, needed string }{
		"one for the program": {"root", "root", "sudo", ".local", ".local"},
		"two in one line":     {"root", "root", "doas", ".cache/nadezhda-src .local", ".local .cache/nadezhda-src"},
		"one with others in it": {
			"root", "root", "sudo", ".local .local/bin .cache .cache/nadezhda-src", ".local .cache",
		},
		"one inside of the clone, where git writes": {
			"root", "somebody else", "sudo", ".cache/nadezhda-src/.git/objects/.theirs", ".cache/nadezhda-src",
		},
		"one of somebody without a name":     {"UNKNOWN", "somebody else", "sudo", ".local", ".local"},
		"one that nobody here can give back": {"root", "root", "as root:", ".local", ".local"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			var theirs []string
			for folder := range strings.FieldsSeq(tc.theirs) {
				theirs = append(theirs, filepath.Join(m.home, folder))
			}
			m.leaveToSomebodyElse(tc.owner, theirs...)
			if tc.tool != "as root:" {
				m.command(tc.tool, `exec "$@"`)
			}
			out, err := m.install()
			m.expectNothingInstalled(out, err)
			said := "  x parts of your home belong to " + tc.whose + ". Run this installer again after:  " + tc.tool + " "
			_, command, isSaid := strings.Cut(out, said)
			if !isSaid || strings.Contains(out, "downloaded") {
				t.Fatalf("want %q and no download in:\n%s", said, out)
			}
			want := "-R\nowner\n"
			for folder := range strings.FieldsSeq(tc.needed) {
				want += filepath.Join(m.home, folder) + "\n"
			}
			command, _, _ = strings.Cut(command, "\n")
			if got, err := m.shell(command); err != nil || got != want {
				t.Errorf("%s: %v, chown gets\n%s\nwant\n%s", command, err, got, want)
			}
		})
	}
}

func TestInstallerIsNotStoppedByFoldersThatItCanDoWithout(t *testing.T) {
	for name, tc := range map[string]struct {
		folder   string
		isShared bool
	}{
		"what somebody else has built in the clone": {".cache/nadezhda-src/bin", false},
		"a neighbor in the cache":                   {".cache/other", false},
		"one that others share":                     {".cache", true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, workingBinary)
			git := filepath.Join(".cache", "nadezhda-src", ".git")
			m.write(filepath.Join(git, "read-only"), "")
			if err := os.Chmod(filepath.Join(m.home, git, "read-only"), 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(ofSomebodyElse, filepath.Join(m.home, git, "link")); err != nil {
				t.Fatal(err)
			}
			folder := filepath.Join(m.home, tc.folder)
			m.leaveToSomebodyElse("root", folder)
			if tc.isShared {
				m.env = append(m.env, "THEIRS=", "SHARED="+folder)
			}
			if out, err := m.install(); err != nil {
				t.Errorf("install: %v\n%s", err, out)
			}
		})
	}

	t.Run("its own clone, started in another one, but not the cache", func(t *testing.T) {
		project, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		m := newMachineWithoutRelease(t)
		cache := filepath.Join(m.home, ".cache")
		m.leaveToSomebodyElse("root", filepath.Join(cache, "nadezhda-src"))
		if out, err := m.shell(`cd "$1"; bash install.sh`, project); err != nil {
			t.Errorf("install: %v\n%s", err, out)
		}
		m.leaveToSomebodyElse("root", cache)
		want := "after:  as root: chown -R owner " + cache + "\n"
		out, err := m.shell(`cd "$1"; bash install.sh`, project)
		if err == nil || !strings.Contains(strings.ReplaceAll(out, `\`, ""), want) {
			t.Errorf("install: %v, want %q in:\n%s", err, want, out)
		}
	})

	t.Run("a link, which chown would not follow", func(t *testing.T) {
		m := newMachine(t, workingBinary)
		link := filepath.Join(m.home, ".local")
		if err := os.Symlink(t.TempDir(), link); err != nil {
			t.Fatal(err)
		}
		m.leaveToSomebodyElse("root", link)
		out, err := m.install()
		if want := fmt.Sprintf(cannotInstall, link+"/bin"); !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
		m.expectNothingInstalled(out, err)
	})

	t.Run("the whole home, as root has another one", func(t *testing.T) {
		m := newMachine(t, workingBinary)
		m.leaveToSomebodyElse("root", m.home)
		out, err := m.install()
		if want := fmt.Sprintf(cannotInstall, m.home+"/.local/bin"); !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
		m.expectNothingInstalled(out, err)
	})
}

func TestInstallerPutsNothingIntoAFolderWithTheNameOfTheProgram(t *testing.T) {
	m := newMachine(t, workingBinary)
	folder := filepath.Join(m.root, "tools", "nadezhda")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := m.install("--prefix", filepath.Dir(folder))
	if !strings.Contains(out, folder+" is a folder; choose another directory with --prefix") || strings.Contains(out, "downloaded") {
		t.Errorf("want the reason and no download in:\n%s", out)
	}
	m.expectNothingInstalled(out, err)
	if files, err := os.ReadDir(folder); err != nil || len(files) > 0 {
		t.Errorf("%v, the folder has %v, want nothing in it", err, files)
	}
}

func TestInstallerFailsWhenItCannotWriteToTheCacheFolder(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.write(".cache", "")
	out, err := m.install()
	want := "cannot write to " + filepath.Join(m.home, ".cache") + "; give the folder back to your user"
	if !strings.Contains(out, want) {
		t.Errorf("the output does not say %q:\n%s", want, out)
	}
	m.expectNothingInstalled(out, err)
}

func TestInstallerKeepsANadezhdaThatWorksWhenTheNewOneIsOfNoUse(t *testing.T) {
	const mine = "#!/bin/sh\necho mine\n"
	for problem, tc := range map[string]struct {
		release, env string
		status       int
		want         string
	}{
		"it does not start":            {"#!/bin/sh\nexit 126\n", "", 1, "the new nadezhda does not start, so it was not installed"},
		"the disk is full":             {workingBinary, "COPY_ENDS_WITH=exit 1", 1, ".local/bin; choose another directory with --prefix"},
		"it is stopped while it tries": {"#!/bin/sh\nkill $PPID\n", "", statusOf["TERM"], "install failed"},
		"it is stopped while it copies": {
			workingBinary, "COPY_ENDS_WITH=kill $PPID", statusOf["TERM"], "install failed",
		},
	} {
		t.Run(problem, func(t *testing.T) {
			m := newMachine(t, tc.release)
			m.write(".local/bin/nadezhda", mine)
			m.env = append(m.env, tc.env)
			out, err := m.install()
			if exitCode(err) != tc.status || !strings.Contains(out, tc.want) {
				t.Errorf("exit = %v, want %d and %q in the output:\n%s", err, tc.status, tc.want, out)
			}
			m.expectNothingInstalled(out, err)
			if got := m.read(".local/bin/nadezhda"); got != mine || len(m.list(".local/bin")) != 1 {
				t.Errorf("%q with nadezhda = %q, want the old one and nothing else", m.list(".local/bin"), got)
			}
		})
	}
}

func TestInstallerFailsWhenItCannotGetTheSource(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.command("git", "exit 128")
	m.expectNothingInstalled(m.install())
}

func (m machine) expectNothingInstalled(out string, err error) {
	m.t.Helper()
	if err == nil || strings.Contains(out, "is ready") || !strings.Contains(out, "install failed") {
		m.t.Errorf("exit = %v, want a failure that the output names:\n%s", err, out)
	}
	if config := m.read(".bashrc"); config != "" {
		m.t.Errorf("the failed installation changed the shell configuration: %q", config)
	}
}
