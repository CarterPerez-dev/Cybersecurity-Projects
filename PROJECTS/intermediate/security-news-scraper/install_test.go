// ©AngelaMos | 2026
// install_test.go

package nadezhda

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	workingBinary = "#!/bin/sh\necho nadezhda 9.9.9\n"

	workingGo = `#!/bin/sh
case "$1" in
    env) echo go1.26.5 ;;
    install)
        [ -d ./cmd/nadezhda ] || { echo "stat $PWD/cmd/nadezhda: directory not found" >&2; exit 1; }
        if [ -n "$GOPATH" ]; then
            mkdir -p "$GOPATH/pkg/mod/dependency" && echo code > "$GOPATH/pkg/mod/dependency/code.go"
            [ "$GOFLAGS" = -modcacherw ] || chmod 500 "$GOPATH/pkg/mod/dependency"
        fi
        printf '#!/bin/sh\necho nadezhda built with CGO_ENABLED=%s\n' "$CGO_ENABLED" > "$GOBIN/nadezhda"
        chmod +x "$GOBIN/nadezhda" ;;
esac
`
)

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
	m := machine{t: t, root: root, home: filepath.Join(root, "home"), bin: filepath.Join(root, "bin")}
	for _, dir := range []string{m.home, m.bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m.write(".bashrc", "")
	for _, tool := range []string{
		"basename", "bash", "cat", "chmod", "cp", "cut", "grep", "gzip", "head", "id", "install", "mkdir", "mktemp", "mv", "rm", "sed", "sh",
		"sha256sum", "sort", "tar",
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
	m.command("uname", `case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac`)
	m.downloads(`
    https://api.github.com/*) printf '{\n  "tag_name": "v9.9.9",\n}\n' > "$out" ;;
    */v9.9.9/nadezhda_9.9.9_linux_amd64.tar.gz) cp "` + archive + `" "$out" ;;`)
	m.env = []string{"HOME=" + m.home, "PATH=" + m.bin, "SHELL=/bin/bash", "TMPDIR=" + root}
	return m
}

func newMachineWithoutRelease(t *testing.T) machine {
	t.Helper()
	m := newMachine(t, workingBinary)
	m.downloads("")
	m.command("git", `for last in "$@"; do :; done
if [ "$1" = clone ]; then
    mkdir -p "$last/.git" "$last/cmd/nadezhda"
    echo "module github.com/CarterPerez-dev/nadezhda" > "$last/go.mod"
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

func (m machine) command(name, script string) {
	m.t.Helper()
	if err := os.WriteFile(filepath.Join(m.bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) uninstall(name string) {
	m.t.Helper()
	if err := os.Remove(filepath.Join(m.bin, name)); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) downloads(answers string) {
	m.t.Helper()
	m.command("curl", `for arg in "$@"; do
    case "$arg" in https://*) url="$arg" ;; esac
    [ "$previous" = -o ] && out="$arg"
    previous="$arg"
done
case "$url" in`+answers+`
    *) exit 22 ;;
esac`)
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
	cmd := exec.CommandContext(m.t.Context(), filepath.Join(m.bin, "bash"), append([]string{"-c", script, "bash"}, args...)...)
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
	out, err := m.shell(`bash "$@"`, append([]string{script}, args...)...)
	if left, _ := filepath.Glob(filepath.Join(m.root, "tmp.*")); len(left) > 0 {
		m.t.Errorf("the installer left %q behind", left)
	}
	return out, err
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

func TestInstallerGivesFishItsOwnCommand(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.env = append(m.env, "SHELL=/usr/bin/fish")
	out, err := m.install("--prefix", "my tools")
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	command := `fish_add_path "` + filepath.Join(m.home, "my tools") + `"`
	if !strings.Contains(out, command) || strings.Contains(out, "export PATH=") {
		t.Errorf("want %q for fish:\n%s", command, out)
	}
	if got := m.read(".config/fish/conf.d/nadezhda.fish"); got != command+"\n" {
		t.Errorf("a new terminal runs %q, want %q", got, command)
	}
}

func TestInstallerIsQuietAboutAPATHThatAlreadyWorks(t *testing.T) {
	m := newMachine(t, workingBinary)
	prefix := filepath.Join(m.home, "tools")
	m.env = append(m.env, "PATH="+m.bin+":"+prefix)
	out, err := m.install("--prefix", prefix)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if strings.Contains(out, "export PATH=") {
		t.Errorf("the command already works in this terminal:\n%s", out)
	}
	if out, err := m.shell("nadezhda version"); err != nil {
		t.Errorf("nadezhda version: %v\n%s", err, out)
	}
}

func TestRelativePrefixWorksFromEveryDirectory(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T) machine{
		"release": func(t *testing.T) machine { return newMachine(t, workingBinary) },
		"source":  newMachineWithoutRelease,
	} {
		for _, args := range [][]string{{"--prefix", "my tools"}, {"--prefix=my tools"}} {
			t.Run(name+" "+args[0], func(t *testing.T) {
				m := prepare(t)
				if out, err := m.install(args...); err != nil {
					t.Fatalf("install: %v\n%s", err, out)
				}
				if out, err := m.shell(". ~/.bashrc\ncd /\nnadezhda version"); err != nil {
					t.Errorf("in a new terminal: %v\n%s", err, out)
				}
			})
		}
	}
}

func TestPrefixNeedsADirectory(t *testing.T) {
	for _, arg := range []string{"--prefix", "--prefix="} {
		m := newMachine(t, workingBinary)
		out, err := m.install(arg)
		if !strings.Contains(out, "--prefix needs a directory") {
			t.Errorf("%s: the output does not say what is missing:\n%s", arg, out)
		}
		m.expectNothingInstalled(out, err)
	}
}

func TestInstallerExtendsTheFileThatBashAlreadyReads(t *testing.T) {
	const mine = "export EDITOR=vim\n"
	startupFiles := []string{".bashrc", ".bash_profile", ".bash_login", ".profile"}
	for _, tc := range []struct {
		existing []string
		extended string
	}{
		{[]string{".bashrc", ".bash_profile", ".bash_login", ".profile"}, ".bashrc"},
		{[]string{".bash_profile", ".bash_login", ".profile"}, ".bash_profile"},
		{[]string{".bash_login", ".profile"}, ".bash_login"},
		{[]string{".profile"}, ".profile"},
		{nil, ".profile"},
	} {
		t.Run("with "+strings.Join(tc.existing, " "), func(t *testing.T) {
			m := newMachine(t, workingBinary)
			if err := os.Remove(filepath.Join(m.home, ".bashrc")); err != nil {
				t.Fatal(err)
			}
			before := map[string]string{}
			for _, name := range tc.existing {
				before[name] = mine
				m.write(name, mine)
			}
			if out, err := m.install(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			for _, name := range startupFiles {
				added, kept := strings.CutPrefix(m.read(name), before[name])
				if extended := strings.Contains(added, "export PATH="); !kept || extended != (name == tc.extended) || !extended && added != "" {
					t.Errorf("%s = %q, want the PATH line only in %s", name, m.read(name), tc.extended)
				}
			}
		})
	}
}

func TestInstallerAddsItsPATHLineExactlyOnce(t *testing.T) {
	m := newMachine(t, workingBinary)
	m.write(".bashrc", "alias news="+filepath.Join(m.home, ".local", "bin", "nadezhda")+"\n")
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

func TestSourceBuildIsStatic(t *testing.T) {
	m := newMachineWithoutRelease(t)
	if out, err := m.install(); err != nil || !strings.Contains(out, "built with CGO_ENABLED=0") {
		t.Errorf("install: %v\n%s", err, out)
	}
}

func TestSourceBuildInstallsGitFirst(t *testing.T) {
	m := newMachineWithoutRelease(t)
	git, packaged := filepath.Join(m.bin, "git"), filepath.Join(m.bin, "git.deb")
	if err := os.Rename(git, packaged); err != nil {
		t.Fatal(err)
	}
	m.command("apt-get", `echo "Reading package lists..."
if [ "$1" = install ]; then
    echo "Setting up git ..."
    mv "`+packaged+`" "`+git+`"
fi`)
	out, err := m.install()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Setting up git") {
		t.Errorf("the output of the package manager is hidden:\n%s", out)
	}
}

func (m machine) offerGo(checksum func(archive []byte) string) {
	m.t.Helper()
	path := m.pack("go/bin/go", workingGo)
	archive, err := os.ReadFile(path)
	if err != nil {
		m.t.Fatal(err)
	}
	m.downloads(`
    https://go.dev/VERSION*) printf 'go1.26.5\ntime 2026-01-01T00:00:00Z\n' > "$out" ;;
    */go1.26.5.linux-amd64.tar.gz) cp "` + path + `" "$out" ;;
    */go1.26.5.linux-amd64.tar.gz.sha256) printf %s ` + checksum(archive) + ` > "$out" ;;`)
}

func TestSourceBuildDownloadsGoOnlyForItself(t *testing.T) {
	const mine = "the toolchain of the user"
	for name, prepare := range map[string]func(m machine){
		"without Go":             func(m machine) { m.uninstall("go") },
		"with a Go that is old":  func(m machine) { m.command("go", "echo go1.20.14") },
		"with a Go that crashes": func(m machine) { m.command("go", "exit 2") },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachineWithoutRelease(t)
			prepare(m)
			m.write(".local/go/VERSION", mine)
			m.offerGo(func(archive []byte) string { return fmt.Sprintf("%x", sha256.Sum256(archive)) })
			out, err := m.install()
			if err != nil || !strings.Contains(out, "built with CGO_ENABLED=0") {
				t.Errorf("install: %v\n%s", err, out)
			}
			if got := m.read(".local/go/VERSION"); got != mine {
				t.Errorf("~/.local/go/VERSION = %q, want the user's Go left alone", got)
			}
		})
	}
}

func TestSourceBuildRefusesAGoThatDoesNotMatchItsChecksum(t *testing.T) {
	m := newMachineWithoutRelease(t)
	m.uninstall("go")
	m.offerGo(func([]byte) string { return fmt.Sprintf("%x", sha256.Sum256([]byte("another archive"))) })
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

func TestInstallerFailsWhenItCannotPutTheBinaryInPlace(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write everywhere")
	}
	m := newMachine(t, workingBinary)
	prefix := filepath.Join(m.home, "readonly")
	if err := os.Mkdir(prefix, 0o500); err != nil {
		t.Fatal(err)
	}
	out, err := m.install("--prefix", prefix)
	if !strings.Contains(out, "cannot write nadezhda to "+prefix) {
		t.Errorf("the output does not say what went wrong:\n%s", out)
	}
	m.expectNothingInstalled(out, err)
}

func TestInstallerFailsWhenTheBinaryDoesNotRun(t *testing.T) {
	m := newMachine(t, "#!/bin/sh\nexit 126\n")
	m.expectNothingInstalled(m.install())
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
