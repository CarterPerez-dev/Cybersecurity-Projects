// ©AngelaMos | 2026
// install.rs

//! What a user has after running install.sh.
//!
//! Each test sets up a machine: a home directory and a PATH that holds a few
//! basic tools and nothing else. The network, the compiler, and everything that
//! would change the real machine are stand-ins. The script is the real one, and
//! what the pretended build installs is the real binary. The machine is a Linux
//! one, because a new terminal on macOS reads other files.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use common::{installed, path_str, project_file};
use tempfile::TempDir;

/// Held to write a script and to start a terminal. A terminal that starts while
/// another test writes a script has that file open for a moment as well, and nobody
/// can run a file that is open for writing.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const TOOLS: [&str; 19] = [
    "awk", "bash", "basename", "cat", "cp", "date", "dirname", "grep", "head", "ln", "mkdir",
    "mktemp", "mv", "rm", "setsid", "sleep", "timeout", "uname", "wc",
];

/// The bash of a new terminal, and the one of a login over ssh. An interactive
/// bash takes the terminal of whoever runs these tests away from them, unless it
/// has a session of its own.
const NEW_SHELLS: [&str; 2] = ["setsid -w bash -ic", "setsid -w bash -lic"];

const LOGIN_SHELL_OF_A_JOB: &str = "bash -lc";

/// Whoever runs the tests, the installer is run by an ordinary user.
const ID: &str = r#"
case "$1" in -un) echo owner ;; *) echo 1000 ;; esac
"#;

const ID_OF_ROOT: &str = r#"
case "$1" in -un) echo root ;; *) echo 0 ;; esac
"#;

const SH: &str = r#"
case "$2" in
    *:/usr/sbin:/sbin*"command -v setcap") PATH="$PATH:$MACHINE/sbin"; command -v setcap; exit ;;
esac
exec /bin/sh "$@"
"#;

/// Installs the binary under test instead of compiling one. A relative root
/// would be a folder of this project, because the installer builds in there.
const CARGO: &str = r#"
if [ "$1" = --version ]; then echo "cargo 1.97.0 (2026-06-30)"; exit; fi
echo "$*" >> "$MACHINE/builds"
root="${CARGO_HOME:-$HOME/.cargo}"
target="$MACHINE/target-in-the-project"
force=no
while [ $# -gt 0 ]; do
    case "$1" in --root) root="$2" ;; --target-dir) target="$2" ;; --force) force=yes ;; esac
    shift
done
case "$root" in /*) ;; *) echo "error: relative root $root" >&2; exit 101 ;; esac
if [ -e "$root/bin/tlsfp" ] && [ ! -e "$root/.crates.toml" ] && [ "$force" = no ]; then
    echo "error: binary tlsfp already exists in destination" >&2
    exit 101
fi
mkdir -p "$target" "$root/bin" && cp "$BUILT" "$root/bin/tlsfp" && : > "$root/.crates.toml"
"#;

/// The cargo of an older distribution, which cannot read this workspace.
const OLD_CARGO: &str = r#"
if [ "$1" = --version ]; then echo "cargo 1.75.0"; exit; fi
echo "error: feature edition2024 is required" >&2
exit 101
"#;

/// Stands in for curl and for wget, which write to the file behind an o or an O.
/// It knows two addresses: the one of rustup's own installer, told not to touch
/// PATH, and the one of FoxIO's list, which fails if there is no such file. Both
/// can break off after what they have sent.
const DOWNLOAD: &str = r#"
echo "$*" >> "$MACHINE/downloads"
file=-
while [ $# -gt 1 ]; do
    case "$1" in --*) ;; -*o|-*O) file="$2" ;; esac
    shift
done
case "$1" in
    *sh.rustup.rs*) answer="$MACHINE/rustup.sh" ;;
    *) answer="$MACHINE/list" ;;
esac
[ -f "$answer" ] || exit 22
if [ "$file" = - ]; then cat "$answer"; else cp "$answer" "$file"; fi
if [ -f "$MACHINE/breaks-off" ]; then exit 18; fi
"#;

/// Rows in the form of FoxIO's list, and one of them twice.
const LIST: &str = "\
Application,ja4,ja4x
Chromium Browser,t13d1516h2_8daaf6152771_02713d6af862,
Chromium Browser,t13d1516h2_8daaf6152771_02713d6af862,
Sliver/Havoc C2 Server,,000000000000_4f24da86fad6_bf0f0589fc03
";

/// The most the installer takes for a list, in bytes.
const LIST_LIMIT: usize = 1 << 20;

const RUSTUP: &str = r#"
case " $* " in *" -y "*) ;; *) echo "1) Proceed with standard installation" >&2; exit 1 ;; esac
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
mkdir -p "$cargo_home/bin" && cp "$MACHINE/cargo" "$cargo_home/bin/cargo"
mkdir -p "${RUSTUP_HOME:-$HOME/.rustup}/toolchains"
cat > "$cargo_home/env" <<'ENV'
case ":${PATH}:" in
    *:"$HOME/.cargo/bin":*) ;;
    *) export PATH="$HOME/.cargo/bin:$PATH" ;;
esac
ENV
case " $* " in *" --no-modify-path "*) ;; *) echo ". $cargo_home/env" >> "$HOME/.profile" ;; esac
"#;

/// The cargo of a machine that has rustup: whichever toolchain is asked for,
/// and an old one if none is.
const CARGO_OF_RUSTUP: &str = r#"
if [ "$RUSTUP_TOOLCHAIN" = stable ] && [ -f "$MACHINE/stable" ]; then
    exec "$MACHINE/cargo" "$@"
fi
exec "$MACHINE/old-cargo" "$@"
"#;

const RUSTUP_COMMAND: &str = r#"
[ "$1 $2 $3" = "toolchain install stable" ] && : > "$MACHINE/stable"
case " $* " in *" --no-self-update "*) exit ;; esac
[ -e "$HOME/.cargo/bin/rustup" ] && exit
echo "error: rustup is not installed at '$HOME/.cargo'" >&2
exit 1
"#;

struct System {
    package_manager: &'static str,
    without_a_question: &'static str,
    for_the_build: &'static str,
    with_setcap: &'static str,
}

const SYSTEMS: [System; 5] = [
    System {
        package_manager: "apt-get",
        without_a_question: "install -y",
        for_the_build: "libpcap-dev pkg-config build-essential",
        with_setcap: "libcap2-bin",
    },
    System {
        package_manager: "dnf",
        without_a_question: "install -y",
        for_the_build: "libpcap-devel pkgconf-pkg-config gcc make",
        with_setcap: "libcap",
    },
    System {
        package_manager: "pacman",
        without_a_question: "--noconfirm",
        for_the_build: "libpcap pkgconf base-devel",
        with_setcap: "libcap",
    },
    System {
        package_manager: "zypper",
        without_a_question: "install -y",
        for_the_build: "libpcap-devel pkg-config gcc make",
        with_setcap: "libcap-progs",
    },
    System {
        package_manager: "apk",
        without_a_question: "add",
        for_the_build: "libpcap-dev pkgconfig build-base",
        with_setcap: "libcap",
    },
];

impl System {
    fn installs(&self, packages: &str, as_root: &str) -> bool {
        as_root.lines().any(|command| {
            command.starts_with(self.package_manager)
                && command.contains(self.without_a_question)
                && command.ends_with(&format!(" {packages}"))
        })
    }
}

/// Installs what it finds in the folder of packages. Like the real one, it talks
/// about it on standard output, and reads answers from standard input.
const PACKAGE_MANAGER: &str = r#"
[ "$IS_ROOT" = yes ] || { echo "are you root?" >&2; exit 100; }
if [ "$1" = update ]; then : > "$MACHINE/lists"; fi
if [ "${0##*/}" = apt-get ] && [ ! -f "$MACHINE/lists" ]; then
    echo "E: Unable to locate package" >&2
    exit 100
fi
echo "Reading package lists..."
cat > /dev/null
for package; do
    if [ -d "$MACHINE/packages/$package" ]; then cp -R "$MACHINE/packages/$package/." "$MACHINE"; fi
done
"#;

/// Clones a repository that has the project where the real one has it.
const GIT: &str = r#"
echo "$*" >> "$MACHINE/git-commands"
if [ "$1" != clone ]; then exit; fi
for last; do :; done
mkdir -p "$last/PROJECTS/intermediate"
ln -s "$PROJECT" "$last/PROJECTS/intermediate/ja3-ja4-tls-fingerprinting"
"#;

const SUDO: &str = r#"
echo "$*" >> "$MACHINE/as-root"
export IS_ROOT=yes
exec "$@"
"#;

const REFUSES: &str = "\nexit 1\n";

const SHOWS_ITS_ARGUMENTS: &str = r#"
for argument; do echo "$argument"; done
"#;

const SETCAP: &str = r#"
echo "$*" >> "$MACHINE/granted"
"#;

/// In a container the kernel refuses to start a program that asks for a capability the
/// container does not have, until somebody takes the wish away.
const SETCAP_IN_A_CONTAINER: &str = r#"
echo "$*" >> "$MACHINE/granted"
for binary; do :; done
if [ "$1" = -r ]; then cp "$MACHINE/before" "$binary"; exit; fi
cp "$binary" "$MACHINE/before"
printf '#!/bin/sh\nexit 126\n' > "$binary"
"#;

/// The timeout of BusyBox has a status of its own for a program that took too long.
const ENDED_BY_BUSYBOX: &str = "\nexit 143\n";

const JUST: &str = r#"
[ -f justfile ] || exit 1
echo "Available recipes"
"#;

const JUST_OF_UBUNTU: &str = r#"
echo "error: Unknown attribute group" >&2
exit 1
"#;

const FISH: &str = r#"
exec bash -c '
set() { PATH="$3:$PATH"; }
for settings in "$HOME"/.config/fish/conf.d/*.fish; do . "$settings"; done
eval "$2"' fish "$@"
"#;

const RUSTUP_IN_FISH: &str = r#"
case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) PATH="$HOME/.cargo/bin:$PATH" ;; esac
"#;

fn uname(system: &str, architecture: &str) -> String {
    format!("\ncase \"$1\" in -m) echo {architecture} ;; *) echo {system} ;; esac\n")
}

struct Machine {
    root: TempDir,
}

impl Machine {
    /// A machine without Rust.
    fn new() -> Self {
        let machine = Self {
            root: TempDir::new().unwrap(),
        };
        for folder in ["bin", "sbin", "home", "packages"] {
            fs::create_dir(machine.path(folder)).unwrap();
        }
        for tool in TOOLS {
            let found = installed(tool).unwrap_or_else(|| panic!("this test needs {tool}"));
            symlink(found, machine.path("bin").join(tool)).unwrap();
        }
        machine.script("bin/id", ID);
        machine.script("bin/sh", SH);
        machine.script("bin/curl", DOWNLOAD);
        machine.script("cargo", CARGO);
        machine.script("rustup.sh", RUSTUP);
        fs::write(machine.path("list"), LIST).unwrap();
        machine
    }

    /// A machine without Rust that has this wget and no curl.
    fn with_wget(wget: &str) -> Self {
        let machine = Self::new();
        fs::remove_file(machine.path("bin/curl")).unwrap();
        machine.script("bin/wget", wget);
        machine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn script(&self, name: &str, body: &str) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _writing = ONE_AT_A_TIME.lock().unwrap();
        if path.is_symlink() {
            fs::remove_file(&path).unwrap();
        }
        fs::write(&path, format!("#!/bin/sh{body}")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The folder cargo puts binaries in.
    fn cargo_bin(&self) -> PathBuf {
        self.path("home/.cargo/bin")
    }

    /// Opens a terminal with this PATH, types these commands into it, and
    /// returns everything it showed.
    fn terminal(&self, path: &str, commands: &str) -> String {
        let starting = ONE_AT_A_TIME.lock().unwrap();
        let terminal = Command::new(self.path("bin/bash"))
            .args(["-c", &format!("exec 2>&1\n{commands}")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .current_dir(self.path("home"))
            .env_clear()
            .env("HOME", self.path("home"))
            .env("SHELL", "/bin/bash")
            .env("PATH", path)
            .env("MACHINE", self.root.path())
            .env("BUILT", env!("CARGO_BIN_EXE_tlsfp"))
            .env("INSTALLER", project_file("install.sh"))
            .env("PROJECT", project_file(""))
            .spawn()
            .unwrap();
        drop(starting);
        String::from_utf8(terminal.wait_with_output().unwrap().stdout).unwrap()
    }

    /// Starts a shell the way `new_shell` says, which reads whatever such a shell
    /// reads, and returns what these commands print in it.
    fn shell(&self, new_shell: &str, commands: &str) -> String {
        let command = format!("{new_shell} '{commands}' 2>/dev/null");
        self.terminal(&self.default_path(), &command)
    }

    fn instead_of_installing(&self, environment: &str, options: &str, commands: &str) -> String {
        let installer = fs::read_to_string(project_file("install.sh")).unwrap();
        let prepares = installer.strip_suffix("main </dev/null\n").unwrap();
        let script = format!("{prepares}{commands}\n");
        fs::write(self.path("home/prepares.sh"), script).unwrap();
        let command = format!("{environment} bash prepares.sh {options}");
        self.terminal(&self.default_path(), &command)
    }

    /// Checks that every new bash finds this binary.
    fn is_found_in_new_shells(&self, binary: &Path) {
        for new_shell in NEW_SHELLS.iter().chain([&LOGIN_SHELL_OF_A_JOB]) {
            let shown = self.shell(new_shell, WHICH);
            assert_eq!(found_at(&shown), binary, "{new_shell}: {shown}");
        }
    }

    fn is_found_in_a_new_fish(&self, path: &str, binary: &Path) {
        let shown = self.terminal(path, &format!("fish -ic '{WHICH}' 2>/dev/null"));
        assert_eq!(found_at(&shown), binary, "{path}: {shown}");
    }

    fn settings_of_fish(&self, file: &str, content: &str) {
        let folder = self.path("home/.config/fish/conf.d");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(file), content).unwrap();
    }

    fn default_path(&self) -> String {
        path_str(&self.path("bin")).to_owned()
    }

    /// The PATH of a terminal that finds the installed command.
    fn path_with_the_command(&self) -> String {
        format!("{}:{}", path_str(&self.cargo_bin()), self.default_path())
    }

    /// Checks that the binary is there and fails with what the terminal showed
    /// if it is not.
    fn has_the_binary(&self, shown: &str) {
        assert!(self.cargo_bin().join("tlsfp").is_file(), "{shown}");
    }
}

const WHICH: &str = "command -v tlsfp || echo not found";

fn found_at(shown: &str) -> &Path {
    Path::new(shown.trim_end().lines().last().unwrap())
}

#[test]
fn every_new_shell_finds_the_command() {
    let machine = Machine::new();
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    assert!(shown.contains("open a new one"), "{shown}");
    machine.is_found_in_new_shells(&machine.cargo_bin().join("tlsfp"));
}

/// At a login bash reads the first of .bash_profile, .bash_login, and .profile.
/// A new file in front of the one the user has would switch that one off.
#[test]
fn the_startup_files_the_user_has_stay_in_use() {
    const CONTENT: &str = "KEPT=yes # as in .bashrc\n";
    let files = [".bash_profile", ".bash_login", ".profile"];
    for (at, file) in files.iter().enumerate() {
        let machine = Machine::new();
        let home = machine.path("home");
        for present in [".bashrc"].iter().chain(&files[at..]) {
            fs::write(home.join(present), CONTENT).unwrap();
        }
        machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);

        for absent in &files[..at] {
            assert!(!home.join(absent).exists(), "{absent} next to {file}");
        }
        for other in &files[at + 1..] {
            let content = fs::read_to_string(home.join(other)).unwrap();
            assert_eq!(content, CONTENT, "{other} after {file}");
        }
        for new_shell in NEW_SHELLS {
            let shown = machine.shell(new_shell, "echo kept: $KEPT");
            assert!(shown.contains("kept: yes"), "{new_shell} with {file}");
        }
        machine.is_found_in_new_shells(&machine.cargo_bin().join("tlsfp"));
    }
}

#[test]
fn a_login_finds_the_command_when_bashrc_stops_for_all_but_terminals() {
    const BASHRC: &str = "case $- in\n    *i*) ;;\n      *) return;;\nesac\n";
    const PROFILE: &str = "if [ -f \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n";
    let machine = Machine::new();
    fs::write(machine.path("home/.bashrc"), BASHRC).unwrap();
    fs::write(machine.path("home/.profile"), PROFILE).unwrap();
    machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    machine.is_found_in_new_shells(&machine.cargo_bin().join("tlsfp"));
}

/// Tools that manage the files of a home directory often make them read-only.
#[test]
fn a_startup_file_that_cannot_be_written_does_not_stop_the_installation() {
    let machine = Machine::new();
    let managed = machine.path("home/.profile");
    symlink(machine.path("managed/profile"), &managed).unwrap();
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    assert!(shown.contains("tlsfp is installed"), "{shown}");
    let warning = format!("cannot write to {}", path_str(&managed));
    assert!(shown.contains(&warning), "{shown}");
    assert!(shown.contains("add that line and open a new"), "{shown}");
    let terminal = machine.shell(NEW_SHELLS[0], WHICH);
    assert_eq!(found_at(&terminal), machine.cargo_bin().join("tlsfp"));
}

#[test]
fn startup_files_that_cannot_be_written_make_one_piece_of_advice() {
    let machine = Machine::new();
    for file in [".bashrc", ".profile"] {
        let managed = machine.path("managed").join(file);
        symlink(managed, machine.path("home").join(file)).unwrap();
    }
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    let advice = "; add that line and open a new one, or run:";
    assert!(shown.contains(advice), "{shown}");
}

/// zsh and fish look for their files in the folder that a variable names.
#[test]
fn startup_files_that_were_moved_are_found() {
    const IN_ANOTHER_FOLDER: &str = "mkdir dotfiles work; cd work";
    for (shell, moved, file) in [
        ("zsh", r#"ZDOTDIR="$HOME/dotfiles""#, ".zshrc"),
        ("zsh", r#"ZDOTDIR="$HOME/dotfiles""#, ".zprofile"),
        ("zsh", "ZDOTDIR=dotfiles", ".zshrc"),
        (
            "fish",
            r#"XDG_CONFIG_HOME="$HOME/dotfiles""#,
            "fish/conf.d/tlsfp.fish",
        ),
    ] {
        let machine = Machine::new();
        let command =
            format!(r#"{IN_ANOTHER_FOLDER}; SHELL=/bin/{shell} {moved} bash "$INSTALLER""#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let content = fs::read_to_string(machine.path("home/dotfiles").join(file));
        let bin = machine.cargo_bin();
        assert!(
            content.unwrap_or_default().contains(path_str(&bin)),
            "{shown}"
        );
    }
}

#[test]
fn zsh_is_asked_for_a_folder_that_it_does_not_export() {
    const ZSH: &str = r#"
echo "good morning"
ZDOTDIR="$HOME/dotfiles"
eval "$2"
"#;
    let machine = Machine::new();
    machine.script("bin/zsh", ZSH);
    let command = r#"mkdir dotfiles; SHELL=/bin/zsh bash "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    let bin = machine.cargo_bin();
    for file in [".zshrc", ".zprofile"] {
        let content = machine.read(&format!("home/dotfiles/{file}"));
        assert!(content.contains(path_str(&bin)), "{file}: {shown}");
        assert!(!machine.path("home").join(file).exists(), "{file}: {shown}");
    }
}

#[test]
fn startup_files_that_were_moved_are_read_again() {
    for (shell, moved, file) in [
        ("zsh", r#"ZDOTDIR="$HOME/dotfiles""#, ".zshrc"),
        ("zsh", r#"ZDOTDIR="$HOME/dotfiles""#, ".zprofile"),
        (
            "fish",
            r#"XDG_CONFIG_HOME="$HOME/dotfiles""#,
            "fish/conf.d/tlsfp.fish",
        ),
    ] {
        let machine = Machine::new();
        for option in ["--prefix tools", ""] {
            let command = format!(
                r#"mkdir -p dotfiles; SHELL=/bin/{shell} {moved} bash "$INSTALLER" {option}"#
            );
            machine.terminal(&machine.path_with_the_command(), &command);
        }
        let content = machine.read(&format!("home/dotfiles/{file}"));
        let last = content.lines().last().unwrap_or_default();
        let bin = machine.cargo_bin();
        assert!(last.contains(path_str(&bin)), "{file}: {content}");
    }
}

#[test]
fn a_fish_folder_that_cannot_be_written_does_not_stop_the_installation() {
    let machine = Machine::new();
    symlink(machine.path("managed"), machine.path("home/.config")).unwrap();
    let command = r#"SHELL=/usr/bin/fish bash "$INSTALLER" && echo went well"#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert!(shown.ends_with("went well\n"), "{shown}");
    let folder = machine.cargo_bin();
    let line = format!("yourself:  set -gx PATH \"{}\" $PATH\n", path_str(&folder));
    assert!(shown.contains(&line), "{shown}");
    assert!(
        shown.contains("; add that line and open a new one, or run:"),
        "{shown}"
    );
}

/// What a new terminal reads differs from one shell to the next, and .profile is
/// all they have in common.
#[test]
fn the_user_of_a_shell_that_reads_profile_is_asked_to_log_in_again() {
    for shell in ["sh", "ash", "dash", "ksh", "mksh"] {
        let machine = Machine::new();
        let command = format!(r#"SHELL=/bin/{shell} bash "$INSTALLER""#);
        let shown = machine.terminal(&machine.default_path(), &command);
        assert!(shown.contains("; log in again, or run:"), "{shown}");
        let login = machine.shell("sh -lc", WHICH);
        assert_eq!(found_at(&login), machine.cargo_bin().join("tlsfp"));
    }
}

#[test]
fn the_settings_of_other_shells_are_left_to_their_user() {
    let machine = Machine::new();
    let command = r#"SHELL=/usr/bin/tcsh bash "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    let advice = format!(
        "\n  tlsfp is installed. Add {} to the front of the PATH in the settings of tcsh yourself.\n\n",
        path_str(&machine.cargo_bin())
    );
    assert!(shown.contains(&advice), "{shown}");
    assert!(!shown.contains("export PATH="), "{shown}");
    assert!(!machine.path("home/.profile").exists(), "{shown}");
}

#[test]
fn logging_in_again_is_not_enough_after_a_line_that_was_not_written() {
    let machine = Machine::new();
    symlink(
        machine.path("managed/profile"),
        machine.path("home/.profile"),
    )
    .unwrap();
    let command = r#"SHELL=/bin/ksh bash "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert!(
        shown.contains("; add that line and log in again, or run:"),
        "{shown}"
    );
}

#[test]
fn a_second_run_adds_nothing_to_the_startup_files() {
    let machine = Machine::new();
    let files = [".bashrc", ".profile"].map(|file| machine.path("home").join(file));
    for file in &files {
        fs::write(file, format!("# {}\n", path_str(&machine.cargo_bin()))).unwrap();
    }
    let after_a_run = || {
        machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
        files.clone().map(|file| fs::read_to_string(file).unwrap())
    };
    let once = after_a_run();
    assert!(once.iter().all(|content| content.contains("export PATH=")));
    assert_eq!(after_a_run(), once);

    let with_the_line_of_another_program = once.map(|content| {
        let folder = path_str(&machine.path("home/.local/bin")).to_owned();
        format!("{content}export PATH=\"{folder}:$PATH\"\n")
    });
    for (file, content) in files.iter().zip(&with_the_line_of_another_program) {
        fs::write(file, content).unwrap();
    }
    assert_eq!(after_a_run(), with_the_line_of_another_program);
}

#[test]
fn new_shells_find_the_copy_that_was_installed_last() {
    let (default, elsewhere) = (("", ".cargo"), ("--prefix tools", "tools"));
    for (terminal_has_the_default, runs) in [
        (false, &[default, elsewhere, default, elsewhere][..]),
        (true, &[elsewhere, default]),
    ] {
        let machine = Machine::new();
        let path = if terminal_has_the_default {
            machine.path_with_the_command()
        } else {
            machine.default_path()
        };
        for (option, root) in runs {
            machine.terminal(&path, &format!(r#"bash "$INSTALLER" {option}"#));
            let binary = machine.path("home").join(root).join("bin/tlsfp");
            machine.is_found_in_new_shells(&binary);
        }
    }
}

#[test]
fn the_line_in_one_startup_file_is_added_to_the_other() {
    for (shell, has_it, gets_it) in [
        ("bash", ".bashrc", ".profile"),
        ("bash", ".bash_profile", ".bashrc"),
        ("bash", ".bash_login", ".bashrc"),
        ("bash", ".profile", ".bashrc"),
        ("zsh", ".zshrc", ".zprofile"),
        ("zsh", ".zprofile", ".zshrc"),
    ] {
        let machine = Machine::new();
        let line = format!("export PATH=\"{}:$PATH\"\n", path_str(&machine.cargo_bin()));
        let (has_it, gets_it) = (
            machine.path("home").join(has_it),
            machine.path("home").join(gets_it),
        );
        fs::write(&has_it, &line).unwrap();
        let command = format!(r#"SHELL=/bin/{shell} bash "$INSTALLER""#);
        let shown = machine.terminal(&machine.path_with_the_command(), &command);
        assert_eq!(fs::read_to_string(has_it).unwrap(), line, "{shown}");
        let added = fs::read_to_string(gets_it).unwrap_or_default();
        assert!(added.ends_with(&line), "{shown}");
    }
}

#[test]
fn a_line_that_leads_to_the_same_copy_is_not_repeated() {
    let machine = Machine::new();
    let folder = machine.cargo_bin();
    let with_a_slash = format!("export PATH=\"{}/:$PATH\"\n", path_str(&folder));
    for line in [LINE_OF_THE_USER, &with_a_slash] {
        fs::write(machine.path("home/.bashrc"), line).unwrap();
        machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
        assert_eq!(machine.read("home/.bashrc"), line);
    }
}

#[test]
fn a_line_the_user_added_below_does_not_keep_another_copy_first() {
    let install = r#"bash "$INSTALLER""#;
    for line in [
        r#"export PATH="$HOME/tools/bin:$PATH""#,
        "export PATH=$HOME/tools/bin:$PATH",
    ] {
        let machine = Machine::new();
        machine.script("home/tools/bin/tlsfp", ANOTHER_COPY);
        machine.terminal(&machine.default_path(), install);
        let content = machine.read("home/.bashrc") + line + "\n";
        fs::write(machine.path("home/.bashrc"), content).unwrap();
        let before = machine.shell(NEW_SHELLS[0], WHICH);
        assert_eq!(found_at(&before), machine.path("home/tools/bin/tlsfp"));

        machine.terminal(&machine.path_with_the_command(), install);
        machine.is_found_in_new_shells(&machine.cargo_bin().join("tlsfp"));
    }
}

fn advice_for_this_terminal(shown: &str) -> &str {
    let mut last = last_lines(shown).lines();
    last.find(|line| line.trim_start().starts_with("export PATH="))
        .unwrap_or_else(|| panic!("no word about it: {shown}"))
}

/// Nothing a script does changes the PATH of the shell that started it, so all
/// it can do is tell the user what to type.
#[test]
fn the_terminal_it_ran_in_is_told_how_to_find_the_command() {
    let machine = Machine::new();
    let path = machine.default_path();
    let shown = machine.terminal(&path, &format!(r#"bash "$INSTALLER"; {WHICH}"#));
    assert_eq!(found_at(&shown), Path::new("not found"));
    assert!(!shown.contains("tlsfp is ready"), "{shown}");

    let advice = advice_for_this_terminal(&shown);
    let shown = machine.terminal(&path, &format!("{advice}; {WHICH}"));
    assert_eq!(found_at(&shown), machine.cargo_bin().join("tlsfp"));
}

const ANOTHER_COPY: &str = "\necho tlsfp 0.0.1\n";

const LINE_OF_THE_USER: &str = "export PATH=\"$HOME/.cargo/bin:$PATH\"\n";

const LINES_OF_UV: &str = r#"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac
"#;

const VERSION: &str = concat!("tlsfp ", env!("CARGO_PKG_VERSION"), "\n");

fn names_the_copy_that_still_runs(shown: &str, copy: &Path) {
    let advice = "open a new one, and delete that file if it runs there too, or run:";
    let said = format!("This terminal still runs {}; {advice}", path_str(copy));
    assert!(last_lines(shown).contains(&said), "{shown}");
}

#[test]
fn a_copy_that_comes_first_on_the_path_is_named_with_two_ways_out() {
    let machine = Machine::new();
    machine.script("tools/tlsfp", ANOTHER_COPY);
    let other = machine.path("tools/tlsfp");
    let new = machine.cargo_bin().join("tlsfp");
    let tools = machine.path("tools");
    let path = format!("{}:{}", path_str(&tools), machine.path_with_the_command());
    let shown = machine.terminal(&path, &format!(r#"bash "$INSTALLER"; {WHICH}"#));
    assert_eq!(found_at(&shown), other);
    assert!(!shown.contains("updating"), "{shown}");
    assert!(!shown.contains("tlsfp is ready"), "{shown}");
    names_the_copy_that_still_runs(&shown, &other);

    let advice = advice_for_this_terminal(&shown);
    let after_it = machine.terminal(&path, &format!("{advice}; {WHICH}"));
    assert_eq!(found_at(&after_it), new);

    fs::remove_file(other).unwrap();
    let without_it = machine.terminal(&path, WHICH);
    assert_eq!(found_at(&without_it), new);
}

#[test]
fn a_copy_that_new_terminals_do_not_run_may_stay() {
    let machine = Machine::new();
    machine.terminal(
        &machine.default_path(),
        r#"bash "$INSTALLER" --prefix tools"#,
    );
    let tools = machine.path("home/tools/bin");
    let path = format!("{}:{}", path_str(&tools), machine.path_with_the_command());
    for _ in 0..2 {
        let shown = machine.terminal(&path, r#"bash "$INSTALLER""#);
        names_the_copy_that_still_runs(&shown, &tools.join("tlsfp"));
        machine.is_found_in_new_shells(&machine.cargo_bin().join("tlsfp"));
    }
}

#[test]
fn a_copy_that_another_program_keeps_first_is_named() {
    for (shell, new_shell) in [("bash", NEW_SHELLS[0]), ("fish", "fish -ic")] {
        let machine = Machine::new();
        machine.script("bin/fish", FISH);
        let install = format!(r#"SHELL=/bin/{shell} bash "$INSTALLER""#);
        machine.terminal(&machine.default_path(), &install);

        machine.script("home/.local/bin/tlsfp", ANOTHER_COPY);
        let bashrc = machine.read("home/.bashrc") + LINES_OF_UV;
        fs::write(machine.path("home/.bashrc"), bashrc).unwrap();
        machine.settings_of_fish("uv.env.fish", LINES_OF_UV);
        let folder = machine.path("home/.local/bin");
        let path = format!("{}:{}", path_str(&folder), machine.path_with_the_command());
        let shown = machine.terminal(&path, &install);
        let other = folder.join("tlsfp");
        names_the_copy_that_still_runs(&shown, &other);
        assert_eq!(found_at(&machine.shell(new_shell, WHICH)), other);

        fs::remove_file(other).unwrap();
        let without_it = machine.shell(new_shell, WHICH);
        assert_eq!(found_at(&without_it), machine.cargo_bin().join("tlsfp"));
    }
}

#[test]
fn a_terminal_that_ran_another_copy_before_gets_a_command_that_makes_it_forget_that() {
    const TYPED: &str = r#"
tlsfp --version
bash "$INSTALLER" &> log
eval "$(grep "export PATH=" log)"
tlsfp --version
"#;
    for order in [
        &["home/.cargo/bin", "bin", "tools"][..],
        &["tools", "home/.cargo/bin", "bin"],
        &["tools", "bin"],
    ] {
        let machine = Machine::new();
        machine.script("tools/tlsfp", ANOTHER_COPY);
        let path = std::env::join_paths(order.iter().map(|folder| machine.path(folder))).unwrap();
        let versions = machine.terminal(path.to_str().unwrap(), TYPED);
        let log = machine.read("home/log");
        assert_eq!(versions, format!("tlsfp 0.0.1\n{VERSION}"), "{log}");
        let other = machine.path("tools/tlsfp");
        assert!(last_lines(&log).contains(path_str(&other)), "{log}");
    }
}

#[test]
fn a_new_terminal_prefers_what_was_just_installed_to_another_copy() {
    let machine = Machine::new();
    machine.script("tools/tlsfp", ANOTHER_COPY);
    let tools = machine.path("tools");
    let path = format!("{}:{}", path_str(&tools), machine.default_path());
    let shown = machine.terminal(&path, r#"bash "$INSTALLER""#);
    names_the_copy_that_still_runs(&shown, &tools.join("tlsfp"));

    let command = format!("{} '{WHICH}' 2>/dev/null", NEW_SHELLS[0]);
    let in_a_new_one = machine.terminal(&path, &command);
    assert_eq!(found_at(&in_a_new_one), machine.cargo_bin().join("tlsfp"));
}

#[test]
fn only_the_copy_that_is_replaced_is_called_an_update() {
    let machine = Machine::new();
    let install = r#"bash "$INSTALLER""#;
    let first = machine.terminal(&machine.default_path(), install);
    assert!(!first.contains("updating"), "{first}");

    let second = machine.terminal(&machine.default_path(), install);
    let binary = machine.cargo_bin().join("tlsfp");
    let said = format!("existing install at {}, updating", path_str(&binary));
    assert!(second.contains(&said), "{second}");
}

#[test]
fn a_copy_that_cargo_did_not_install_is_replaced() {
    let machine = Machine::new();
    machine.script("home/.cargo/bin/tlsfp", ANOTHER_COPY);
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    let version = machine.terminal(&machine.path_with_the_command(), "tlsfp --version");
    assert_eq!(version, VERSION, "{shown}");
}

#[test]
fn the_binary_goes_where_cargo_home_is() {
    let machine = Machine::new();
    let command = r#"CARGO_HOME="$HOME/moved" bash "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    let binary = machine.path("home/moved/bin/tlsfp");
    assert!(binary.is_file(), "{shown}");
    machine.is_found_in_new_shells(&binary);
}

#[test]
fn a_terminal_that_finds_the_command_gets_no_advice() {
    let machine = Machine::new();
    let projects = machine.path("home/projects");
    fs::create_dir_all(projects.join("tlsfp")).unwrap();
    let line_for_projects = format!("export PATH=\"{}:$PATH\"\n", path_str(&projects));
    let lines_of_the_user = line_for_projects + LINE_OF_THE_USER;
    fs::write(machine.path("home/.bashrc"), &lines_of_the_user).unwrap();
    let path = machine.path_with_the_command();
    let shown = machine.terminal(&path, &format!(r#"bash "$INSTALLER"; {WHICH}"#));
    assert_eq!(found_at(&shown), machine.cargo_bin().join("tlsfp"));
    assert!(shown.contains("on the PATH of this terminal"), "{shown}");
    assert!(shown.contains("tlsfp is ready"), "{shown}");
    assert!(!shown.contains("export PATH"), "{shown}");
    assert_eq!(machine.read("home/.bashrc"), lines_of_the_user);
    assert!(!machine.path("home/.profile").exists(), "{shown}");
}

/// The installer works in the folder of the project, and the user typed the
/// command in another one.
#[test]
fn a_relative_prefix_starts_where_the_user_is() {
    for command in [
        r#"bash "$INSTALLER" --prefix ./tools"#,
        r#"TLSFP_PREFIX=tools bash "$INSTALLER""#,
    ] {
        let machine = Machine::new();
        let path = machine.default_path();
        let shown = machine.terminal(&path, &format!("mkdir work; cd work; {command}"));
        let binary = machine.path("home/work/tools/bin/tlsfp");
        assert!(binary.is_file(), "{shown}");
        machine.is_found_in_new_shells(&binary);
    }
}

#[test]
fn a_terminal_that_finds_the_prefix_finds_it_with_a_slash_at_the_end_too() {
    let machine = Machine::new();
    let bin = machine.path("tools/bin");
    let path = format!("{}:{}", path_str(&bin), machine.default_path());
    let shown = machine.terminal(&path, r#"bash "$INSTALLER" --prefix "$MACHINE/tools/""#);
    assert!(shown.contains("tlsfp is ready."), "{shown}");
    assert!(!machine.path("home/.bashrc").exists(), "{shown}");
}

fn is_refused(machine: &Machine, option: &str, reason: &str) {
    let command = format!(r#"bash "$INSTALLER" {option}; echo "ended with $?""#);
    let shown = machine.terminal(&machine.default_path(), &command);
    assert!(shown.contains(reason), "{shown}");
    assert!(shown.ends_with("ended with 1\n"), "{shown}");
    assert!(!machine.path("builds").exists(), "{option}: {shown}");
}

#[test]
fn a_prefix_without_a_directory_is_refused() {
    for option in ["--prefix", "--prefix=", "--prefix ''"] {
        is_refused(&Machine::new(), option, "--prefix needs a directory");
    }
}

#[test]
fn a_folder_with_the_name_of_the_program_is_left_alone() {
    let machine = Machine::new();
    let folder = machine.cargo_bin().join("tlsfp");
    fs::create_dir_all(&folder).unwrap();
    let reason = format!(
        "{} is a folder; choose another directory with --prefix",
        path_str(&folder)
    );
    is_refused(&machine, "", &reason);
    assert!(folder.read_dir().unwrap().next().is_none());
}

#[test]
fn an_option_it_does_not_have_is_refused() {
    is_refused(&Machine::new(), "--perfix", "unknown option: --perfix");
}

#[test]
fn a_system_it_cannot_install_on_is_refused() {
    for (system, reason) in [
        ("MINGW64_NT-10.0", "Use WSL2"),
        ("FreeBSD", "unsupported OS: FreeBSD"),
    ] {
        let machine = Machine::new();
        machine.script("bin/uname", &uname(system, "x86_64"));
        is_refused(&machine, "", reason);
    }
}

#[test]
fn every_architecture_gets_a_try() {
    for architecture in ["armv7l", "i686", "riscv64"] {
        let machine = Machine::new();
        machine.script("bin/uname", &uname("Linux", architecture));
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
        machine.has_the_binary(&shown);
    }
}

#[test]
fn asking_for_help_installs_nothing() {
    for option in ["-h", "--help"] {
        let machine = Machine::new();
        let command = format!(r#"bash "$INSTALLER" {option} && echo went well"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        assert!(shown.contains("--prefix DIR"), "{shown}");
        assert!(shown.ends_with("went well\n"), "{shown}");
        assert!(!machine.path("builds").exists(), "{shown}");
    }
}

/// The shell leaves the tilde alone if there is something in front of it.
#[test]
fn a_prefix_in_the_home_directory_may_start_with_a_tilde() {
    for (prefix, binary) in [("~/tools", "home/tools/bin/tlsfp"), ("~", "home/bin/tlsfp")] {
        let machine = Machine::new();
        let command = format!(r#"mkdir work; cd work; bash "$INSTALLER" --prefix={prefix}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let binary = machine.path(binary);
        assert!(binary.is_file(), "{shown}");
        machine.is_found_in_new_shells(&binary);
    }
}

#[test]
fn a_cdpath_does_not_get_in_the_way() {
    let machine = Machine::new();
    let command = r#"ln -s "$PROJECT" project; export CDPATH="$HOME"; bash project/install.sh"#;
    let shown = machine.terminal(&machine.default_path(), command);
    machine.has_the_binary(&shown);
}

#[test]
fn a_bash_that_is_called_sh_runs_it() {
    let machine = Machine::new();
    let command = r#"ln -s "$(command -v bash)" sh; ./sh "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    machine.has_the_binary(&shown);

    let script = fs::read_to_string(project_file("install.sh")).unwrap();
    for refused_before_bash_5_1 in ["<(", ">("] {
        assert!(!script.contains(refused_before_bash_5_1));
    }
}

#[test]
fn fish_gets_a_folder_with_a_space_in_one_piece() {
    let machine = Machine::new();
    machine.script("bin/fish", FISH);
    let folder = machine.path("home/my tools/bin");
    let in_two_pieces = format!("fish_add_path {}\n", path_str(&folder));
    machine.settings_of_fish("tlsfp.fish", &in_two_pieces);
    let command = r#"SHELL=/usr/bin/fish bash "$INSTALLER" --prefix "my tools""#;
    machine.terminal(&machine.default_path(), command);
    machine.is_found_in_a_new_fish(&machine.default_path(), &folder.join("tlsfp"));
}

#[test]
fn every_new_fish_runs_the_copy_that_was_installed_last() {
    let machine = Machine::new();
    machine.script("bin/fish", FISH);
    machine.settings_of_fish("rustup.fish", RUSTUP_IN_FISH);
    let (default, elsewhere) = (("", ".cargo"), ("--prefix tools", "tools"));
    let path_with_one = machine.path_with_the_command();
    let tools = machine.path("home/tools/bin");
    let path_with_both = format!("{}:{path_with_one}", path_str(&tools));
    for (option, root) in [default, elsewhere, default, elsewhere] {
        let install = format!(r#"SHELL=/usr/bin/fish bash "$INSTALLER" {option}"#);
        machine.terminal(&path_with_one, &install);
        let binary = machine.path("home").join(root).join("bin/tlsfp");
        for path in [&machine.default_path(), &path_with_one, &path_with_both] {
            machine.is_found_in_a_new_fish(path, &binary);
        }

        let again = machine.terminal(&path_with_one, &install);
        assert!(!again.contains("to PATH in"), "{again}");
    }
}

/// Left to itself, cargo ignores Cargo.lock here and takes the newest version of
/// everything, which nobody has tested.
#[test]
fn the_build_takes_the_versions_in_the_lockfile() {
    for options in ["", "--prefix tools"] {
        let machine = Machine::new();
        let command = format!(r#"bash "$INSTALLER" {options}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let build = fs::read_to_string(machine.path("builds")).unwrap_or(shown);
        assert!(build.starts_with("install "), "{build}");
        assert!(build.contains(" --locked"), "{build}");
    }
}

#[test]
fn a_build_that_fails_is_reported() {
    let machine = Machine::new();
    machine.script(
        "cargo",
        r#"
[ "$1" = --version ] && echo "cargo 1.97.0" && exit
echo "error: linking failed" >&2
exit 101
"#,
    );
    let command = r#"bash "$INSTALLER"; echo "ended with $?""#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert!(shown.contains("install failed"), "{shown}");
    assert!(shown.ends_with("ended with 101\n"), "{shown}");
}

/// The installer of rustup downloads a program and starts it, which some systems do
/// not allow in /tmp.
#[test]
fn everything_temporary_is_in_the_home_directory_and_removed_again() {
    const IN_THE_HOME_DIRECTORY: &str = r#"
case "$TMPDIR" in "$HOME"/.cache/*) ;; *) echo "TMPDIR is $TMPDIR" >&2; exit 1 ;; esac"#;
    let machine = Machine::new();
    machine.script("rustup.sh", &format!("{IN_THE_HOME_DIRECTORY}{RUSTUP}"));
    let command = r#"bash "$INSTALLER" &> log; echo .cache/*"#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert_eq!(shown, ".cache/*\n");
    machine.has_the_binary(&shown);
    assert!(!machine.path("target-in-the-project").exists());
    assert!(!last_lines(&machine.read("home/log")).contains(".cache"));
}

#[test]
fn a_cache_folder_that_cannot_be_written_is_named_with_two_ways_out() {
    for (environment, folder, refuses) in [
        ("", ".cache", "mkdir"),
        ("", ".cache", "mktemp"),
        (r#"XDG_CACHE_HOME="$HOME/caches""#, "caches", "mkdir"),
    ] {
        let machine = Machine::new();
        machine.script(&format!("bin/{refuses}"), REFUSES);
        let command = format!(r#"{environment} bash "$INSTALLER"; echo "ended with $?""#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let end = format!(
            "  x cannot write to {}; give the folder back to your user or set XDG_CACHE_HOME
x install failed
ended with 1\n",
            path_str(&machine.path("home").join(folder))
        );
        assert!(shown.ends_with(&end), "{shown}");
    }
}

fn leaves_only(machine: &Machine, in_work: &str, command: &str) -> String {
    let typed = format!(
        r#"
mkdir -p work project/crates/tlsfp
cp "$INSTALLER" "$PROJECT/Cargo.toml" project
cd work
{command}
cd ..
echo left: work/* project/*
"#
    );
    let shown = machine.terminal(&machine.default_path(), &typed);
    let project = "project/Cargo.toml project/crates project/install.sh";
    let left = format!("left: {in_work} {project}\n");
    assert!(shown.ends_with(&left), "{shown}");
    shown
}

#[test]
fn relative_folders_for_rust_start_where_the_user_is() {
    let machine = Machine::new();
    let command = "CARGO_HOME=moved RUSTUP_HOME=toolchains bash ../project/install.sh";
    let shown = leaves_only(&machine, "work/moved work/toolchains", command);
    let binary = machine.path("home/work/moved/bin/tlsfp");
    assert!(binary.is_file(), "{shown}");
    machine.is_found_in_new_shells(&binary);
}

#[test]
fn a_relative_folder_for_caches_settings_or_data_does_not_count() {
    const LOOKS_FOR_ITS_TMPDIR: &str = r#"
[ -d "$TMPDIR" ] || { echo "there is no $TMPDIR" >&2; exit 1; }"#;
    let machine = Machine::new();
    machine.script("bin/setcap", REFUSES);
    machine.script("rustup.sh", &format!("{LOOKS_FOR_ITS_TMPDIR}{RUSTUP}"));
    let command = "export XDG_CACHE_HOME=cache XDG_CONFIG_HOME=config XDG_DATA_HOME=data
SHELL=/usr/bin/fish bash ../project/install.sh --live";
    let shown = leaves_only(&machine, "work/*", command);
    machine.has_the_binary(&shown);
    let database = machine.path("home/.local/share/tlsfp/intel.db");
    assert!(database.is_file(), "{shown}");
    let named = format!(" --db {} ", path_str(&database));
    assert!(shown.contains(&named), "{shown}");
    let of_fish = machine.path("home/.config/fish/conf.d/tlsfp.fish");
    assert!(of_fish.is_file(), "{shown}");
}

#[test]
fn an_installation_from_the_web_leaves_a_clone_and_says_where() {
    for (environment, caches) in [
        ("", ".cache"),
        (r#"XDG_CACHE_HOME="$HOME/caches""#, "caches"),
    ] {
        let machine = Machine::new();
        machine.script("bin/git", GIT);
        let command = format!(r#"{environment} bash < "$INSTALLER"; echo {caches}/*"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let cloned = machine.read("git-commands");
        let address = concat!(" ", env!("CARGO_PKG_REPOSITORY"), ".git ");
        assert!(cloned.contains(" --depth 1 "), "{cloned}");
        assert!(cloned.contains(address), "{cloned}");
        let left = format!("\n{caches}/tlsfp-src\n");
        assert!(shown.ends_with(&left), "{shown}");
        assert!(!machine.path("target-in-the-project").exists());
        let clone = machine.path("home").join(caches).join("tlsfp-src");
        let said = format!("{}, kept for the next update", path_str(&clone));
        assert!(last_lines(&shown).contains(&said), "{shown}");
    }
}

const CARGO_BEFORE_IT_BUILDS: &str = r#"
if [ "$1" = --version ]; then echo "cargo 1.97.0"; exit; fi"#;

const STOPS: &str = r#"
: > "$MACHINE/stopped"
"#;

const INTERRUPTED: &str = "kill -INT 0\nexit 130\n";

const FAILED: &str = "exit 1\n";

const CTRL_C: &str = "kill -INT 0";

const A_COMPILER_THAT_IS_STILL_ENDING: &str = r#"
if [ ! -e "$MACHINE/ending" ]; then
    for folder; do :; done
    mkdir "$MACHINE/ending" "$folder/of-the-compiler"
    exit 1
fi"#;

#[test]
fn a_run_that_stops_early_leaves_nothing_behind() {
    let path_of_the_host = std::env::var("PATH").unwrap();
    for (program, until_then, run) in [
        ("bin/git", GIT, r#"bash < "$INSTALLER""#),
        ("bin/cargo", CARGO_BEFORE_IT_BUILDS, r#"bash "$INSTALLER""#),
    ] {
        for (how, during_the_clean_up) in [
            (INTERRUPTED, CTRL_C),
            (INTERRUPTED, A_COMPILER_THAT_IS_STILL_ENDING),
            (FAILED, CTRL_C),
        ] {
            let machine = Machine::new();
            machine.script(program, &format!("{until_then}{STOPS}{how}"));
            let rm = format!(
                "
if [ -e \"$MACHINE/stopped\" ]; then {during_the_clean_up}
fi
export PATH='{path_of_the_host}'
exec rm \"$@\"
"
            );
            machine.script("bin/rm", &rm);
            let command = format!("setsid -w {run} &> log; echo .cache/*");
            let shown = machine.terminal(&machine.default_path(), &command);
            assert!(machine.path("stopped").exists(), "{program}");
            let log = machine.read("home/log");
            assert_eq!(shown, ".cache/*\n", "{program}, {how}: {log}");
        }
    }
}

fn is_ignored_here(signal: u32) -> bool {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let mut lines = status.lines();
    let ignored = lines.find_map(|line| line.strip_prefix("SigIgn:\t"));
    u64::from_str_radix(ignored.unwrap(), 16).unwrap() >> (signal - 1) & 1 == 1
}

const INT: u32 = 2;

const SIGNALS_THAT_STOP: [(&str, u32); 3] = [("INT", INT), ("HUP", 1), ("TERM", 15)];

#[test]
fn an_interrupted_installation_ends_although_the_running_program_goes_on() {
    for (name, signal) in SIGNALS_THAT_STOP {
        if is_ignored_here(signal) {
            continue;
        }
        let machine = Machine::new();
        let goes_on = format!("trap '' {name}\nkill -{name} 0\n");
        machine.script("bin/cargo", &format!("{CARGO}{goes_on}"));
        let command = r#"setsid -w bash "$INSTALLER"; echo "ended with $?"; echo .cache/*"#;
        let shown = machine.terminal(&machine.default_path(), command);
        let end = format!("install failed\nended with {}\n.cache/*\n", 128 + signal);
        assert!(shown.ends_with(&end), "{name}: {shown}");
    }
}

#[test]
fn a_second_signal_at_the_first_step_of_the_clean_up_does_not_stop_it() {
    for (name, signal) in SIGNALS_THAT_STOP {
        if is_ignored_here(signal) {
            continue;
        }
        let machine = Machine::new();
        let first = format!("{CARGO_BEFORE_IT_BUILDS}\nkill -{name} \"$PPID\"\n");
        machine.script("bin/cargo", &first);
        let second = format!(
            r#"set -T
trap 'if [ "${{FUNCNAME[0]-}}" = finish ] && [ ! -e "$MACHINE/second" ]; then
    : > "$MACHINE/second"
    kill -{name} $$
fi' DEBUG
"#
        );
        fs::write(machine.path("second-signal"), second).unwrap();
        let command = r#"export BASH_ENV="$MACHINE/second-signal"
setsid -w bash "$INSTALLER"; echo "ended with $?"; echo .cache/*"#;
        let shown = machine.terminal(&machine.default_path(), command);
        let end = format!("install failed\nended with {}\n.cache/*\n", 128 + signal);
        assert!(shown.ends_with(&end), "{name}: {shown}");
        assert!(machine.path("second").exists(), "{name}: {shown}");
    }
}

#[test]
fn an_installation_that_is_interrupted_while_it_gets_git_starts_no_clone() {
    const INTERRUPTED_AND_GOES_ON: &str = r#"
if [ "$1" = install ]; then trap '' INT; kill -INT 0; fi
"#;
    if is_ignored_here(INT) {
        return;
    }
    let machine = Machine::new();
    machine.script("bin/sudo", SUDO);
    let apt_get = format!("{PACKAGE_MANAGER}{INTERRUPTED_AND_GOES_ON}");
    machine.script("bin/apt-get", &apt_get);
    machine.script("packages/git/bin/git", GIT);
    let command = r#"setsid -w bash < "$INSTALLER"; echo "ended with $?""#;
    let shown = machine.terminal(&machine.default_path(), command);
    let end = "install failed\nended with 130\n";
    assert!(shown.ends_with(end), "{shown}");
    assert!(machine.path("bin/git").exists(), "{shown}");
    assert_eq!(machine.read("git-commands"), "", "{shown}");
}

#[test]
fn a_repository_without_the_project_is_not_kept() {
    let machine = Machine::new();
    machine.script(
        "bin/git",
        "\nfor last; do :; done\nmkdir -p \"$last/.git\"\n",
    );
    let command = r#"bash < "$INSTALLER"; echo .cache/*"#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert!(shown.contains("has no PROJECTS/"), "{shown}");
    assert!(shown.ends_with("\n.cache/*\n"), "{shown}");
}

#[test]
fn a_copy_of_the_installer_takes_the_project_it_is_run_in() {
    let machine = Machine::new();
    let command = r#"cp "$INSTALLER" copy.sh; cd "$PROJECT"; bash "$HOME/copy.sh""#;
    let shown = machine.terminal(&machine.default_path(), command);
    machine.has_the_binary(&shown);
}

/// What the installer says once it is done, which is all that some people read.
fn last_lines(shown: &str) -> &str {
    let end = shown.split("--- Verify ---").nth(1);
    end.unwrap_or_else(|| panic!("it did not get there: {shown}"))
}

#[test]
fn the_examples_in_the_last_lines_use_options_the_program_has() {
    let machine = Machine::new();
    let path = machine.path_with_the_command();
    let shown = machine.terminal(&path, r#"bash "$INSTALLER""#);
    let examples: Vec<&str> = last_lines(&shown)
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(_, command)| command.trim())
        .filter(|command| command.starts_with("tlsfp "))
        .collect();
    assert!(!examples.is_empty(), "{shown}");
    for example in examples {
        let command = example.replace("<hash>", "0") + " --help && echo went well";
        let help = machine.terminal(&path, &command);
        assert!(help.ends_with("went well\n"), "{command}: {help}");
    }
}

/// The command in the last lines that imports the list.
fn import_command(shown: &str) -> &str {
    let mut last = last_lines(shown).lines();
    let line = last.find(|line| line.contains("tlsfp intel import"));
    let command = line.and_then(|line| line.split_once(':'));
    command
        .unwrap_or_else(|| panic!("no word about it: {shown}"))
        .1
}

#[test]
fn the_last_lines_say_what_the_import_brought_and_how_to_repeat_it() {
    let address = "https://mirror.example/list?part=1&all";
    let command = format!("FOXIO_LIST_URL='{address}' bash \"$INSTALLER\"");
    for machine in [Machine::new(), Machine::with_wget(DOWNLOAD)] {
        let shown = machine.terminal(&machine.default_path(), &command);
        let brought = "imported 2 fingerprints from the 3 records of FoxIO ja4plus-mapping\n";
        for said in [brought, "import it again:"] {
            assert!(last_lines(&shown).contains(said), "{shown}");
        }
        let details = "repeat one of them";
        assert!(shown.contains(details), "{shown}");
        assert!(!last_lines(&shown).contains(details), "{shown}");

        let newer = LIST.to_owned() + "Safari,t13d2014h2_a09f3c656075_14788d8d241b,\n";
        fs::write(machine.path("list"), newer).unwrap();
        let shown = machine.terminal(&machine.path_with_the_command(), import_command(&shown));
        let brought = "imported 3 fingerprints from the 4 records of FoxIO ja4plus-mapping\n";
        assert!(shown.starts_with(brought), "{shown}");
        let downloads = fs::read_to_string(machine.path("downloads")).unwrap();
        assert_eq!(downloads.matches(address).count(), 2, "{downloads}");
    }
}

/// What the installed program says about the copy of the list in the database.
fn list_on_record(machine: &Machine) -> String {
    let stats = machine.terminal(&machine.path_with_the_command(), "tlsfp intel stats");
    let mut lines = stats.lines();
    let copy = lines.find(|line| line.contains("FoxIO ja4plus-mapping"));
    copy.unwrap_or(&stats).to_owned()
}

/// The first part of a list is a list as well, and would replace the one on record.
#[test]
fn the_command_in_the_last_lines_does_not_import_a_part_of_the_list() {
    for machine in [Machine::new(), Machine::with_wget(DOWNLOAD)] {
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
        let before = list_on_record(&machine);
        assert!(before.contains("fetched       2 "), "{before}");

        let first_rows: Vec<&str> = LIST.lines().take(2).collect();
        fs::write(machine.path("list"), first_rows.join("\n")).unwrap();
        fs::write(machine.path("breaks-off"), "").unwrap();
        let shown = machine.terminal(&machine.path_with_the_command(), import_command(&shown));
        assert_eq!(list_on_record(&machine), before, "{shown}");
    }
}

/// The last lines repeat the first line of the report. A program that stops reading
/// there ends the one that is still writing, which must not be the installer. A pipe
/// holds 64 KiB, and this report is longer.
#[test]
fn a_long_report_does_not_stop_the_installation() {
    let kinds: Vec<String> = (0..10_000).map(|n| format!("ja4kind{n}")).collect();
    let list = format!(
        "Application,ja4,{}\nChromium,t13d1516h2_8daaf6152771_02713d6af862{}\n",
        kinds.join(","),
        ",1".repeat(kinds.len()),
    );
    let machine = Machine::new();
    fs::write(machine.path("list"), list).unwrap();
    let command = r#"bash "$INSTALLER" && echo went well"#;
    let shown = machine.terminal(&machine.default_path(), command);
    let end: Vec<&str> = shown.lines().rev().take(3).collect();
    assert!(shown.ends_with("went well\n"), "{end:?}");
    let brought = "imported 1 fingerprints from the 1 records of FoxIO ja4plus-mapping\n";
    assert!(last_lines(&shown).contains(brought), "{end:?}");
}

/// Installs without FoxIO's list, which is an extra, and returns what the terminal
/// showed. It has to give this reason, and only a download that took too long may
/// blame the time.
fn installed_without_the_list(machine: &Machine, options: &str, reason: &str) -> String {
    let command = format!("{options} bash \"$INSTALLER\" && echo went well");
    let shown = machine.terminal(&machine.default_path(), &command);
    assert!(shown.ends_with("went well\n"), "{shown}");
    assert!(last_lines(&shown).contains("not imported"), "{shown}");
    assert!(shown.contains(reason), "{reason}: {shown}");
    let blames_the_time = shown.contains("seconds");
    assert_eq!(blames_the_time, reason.contains("seconds"), "{shown}");
    shown
}

#[test]
fn no_answer_about_the_list_can_stop_the_installation() {
    let filled_up_to = |size: usize| LIST.to_owned() + &"\n".repeat(size - LIST.len());
    let (too_much, far_too_much) = (filled_up_to(LIST_LIMIT + 1), filled_up_to(3 * LIST_LIMIT));
    let no_list = "sent cannot be imported";
    let too_big = &format!("sent more than {LIST_LIMIT} bytes");
    for (answer, reason) in [
        (Some("<html>Sign in</html>"), no_list),
        (Some("{}"), no_list),
        (Some("[]"), no_list),
        (Some(r#"[{"error": "Sign in"}]"#), no_list),
        (Some(""), no_list),
        (Some(too_much.as_str()), too_big),
        (Some(far_too_much.as_str()), too_big),
        (None, "could not download"),
    ] {
        let machine = Machine::new();
        let list = machine.path("list");
        match answer {
            Some(body) => fs::write(list, body).unwrap(),
            None => fs::remove_file(list).unwrap(),
        }
        let shown = installed_without_the_list(&machine, "", reason);

        fs::write(machine.path("list"), LIST).unwrap();
        let shown = machine.terminal(&machine.path_with_the_command(), import_command(&shown));
        assert!(shown.starts_with("imported 2 fingerprints"), "{shown}");
    }
}

/// The first part of a list looks like a list.
#[test]
fn a_download_that_breaks_off_is_not_imported() {
    let machine = Machine::new();
    machine.script("bin/cargo", CARGO);
    fs::write(machine.path("breaks-off"), "").unwrap();
    installed_without_the_list(&machine, "", "could not download");
}

/// Whoever runs the installer again has the list already, and keeps it whatever
/// comes of the new download.
#[test]
fn a_run_that_cannot_update_the_list_says_that_the_copy_on_record_stays() {
    let install = r#"bash "$INSTALLER" && echo went well"#;
    let machine = Machine::new();
    machine.terminal(&machine.default_path(), install);
    let before = list_on_record(&machine);
    assert!(before.contains("fetched       2 "), "{before}");

    for answer in ["<html>Sign in</html>", ""] {
        match answer {
            "" => fs::remove_file(machine.path("list")).unwrap(),
            page => fs::write(machine.path("list"), page).unwrap(),
        }
        let shown = machine.terminal(&machine.default_path(), install);
        assert!(shown.ends_with("went well\n"), "{shown}");
        let end = last_lines(&shown);
        assert!(end.contains("not updated, the database keeps"), "{shown}");
        assert!(!shown.contains("without it"), "{shown}");
        assert_eq!(list_on_record(&machine), before, "{shown}");
    }
}

/// Whatever answers in place of FoxIO can go on forever, and must not fill the disk
/// until the time is up.
#[test]
fn a_download_is_cut_off_at_the_limit() {
    const PARTS: &str = r#"
for part in 1 2 3 4 5 6 7 8; do
    cat "$MACHINE/part" || exit 23
    echo "$part" >> "$MACHINE/taken"
done
"#;
    const PARTS_UP_TO_THE_LIMIT: usize = 1;
    const PARTS_A_FULL_PIPE_CAN_HOLD: usize = 1;
    let machine = Machine::new();
    machine.script("bin/cargo", CARGO);
    machine.script("bin/curl", PARTS);
    fs::write(machine.path("part"), "\n".repeat(LIST_LIMIT)).unwrap();
    installed_without_the_list(&machine, "", "sent more than");
    let taken = fs::read_to_string(machine.path("taken")).unwrap();
    let parts = taken.lines().count();
    assert!(
        (PARTS_UP_TO_THE_LIMIT..=PARTS_UP_TO_THE_LIMIT + PARTS_A_FULL_PIPE_CAN_HOLD)
            .contains(&parts),
        "{taken}"
    );
}

/// curl can limit the time a download takes, and wget only the pauses in it.
#[test]
fn a_server_that_keeps_silent_does_not_hold_up_the_installation() {
    let (limit, reason) = ("FOXIO_LIST_TIMEOUT=1", "within 1 seconds");
    let machine = Machine::with_wget("\nsleep 60\ncat \"$MACHINE/list\"\n");
    machine.script("bin/cargo", CARGO);
    installed_without_the_list(&machine, limit, reason);

    machine.script("bin/timeout", ENDED_BY_BUSYBOX);
    installed_without_the_list(&machine, limit, reason);

    let machine = Machine::new();
    machine.script("bin/cargo", CARGO);
    machine.script(
        "bin/curl",
        "\necho \"$*\" > \"$MACHINE/downloads\"\nexit 28\n",
    );
    installed_without_the_list(&machine, limit, reason);
    let download = fs::read_to_string(machine.path("downloads")).unwrap();
    assert!(download.contains("--max-time 1 "), "{download}");
}

/// Whoever has Rust already needs neither curl nor wget for anything else.
#[test]
fn a_machine_that_cannot_download_is_told_what_to_install() {
    let machine = Machine::new();
    machine.script("bin/cargo", CARGO);
    fs::remove_file(machine.path("bin/curl")).unwrap();
    let shown = installed_without_the_list(&machine, "", "neither curl nor wget");
    assert!(last_lines(&shown).contains("once curl is installed"));

    machine.script("bin/curl", DOWNLOAD);
    let shown = machine.terminal(&machine.path_with_the_command(), import_command(&shown));
    assert!(shown.starts_with("imported 2 fingerprints"), "{shown}");
}

#[test]
fn the_bundled_feeds_are_in_the_database_afterwards() {
    let machine = Machine::new();
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    let stats = machine.terminal(&machine.path_with_the_command(), "tlsfp intel stats");
    for feed in ["abuse.ch SSLBL", "salesforce/ja3 osx-nix", "tlsfp curated"] {
        assert!(stats.contains(feed), "{feed}: {stats}{shown}");
    }
}

#[test]
fn every_system_gets_what_it_lacks_from_its_own_package_manager() {
    for system in &SYSTEMS {
        for becomes_root in ["sudo", "doas"] {
            let machine = Machine::new();
            machine.script(&format!("bin/{becomes_root}"), SUDO);
            machine.script(&format!("bin/{}", system.package_manager), PACKAGE_MANAGER);
            machine.script("packages/git/bin/git", GIT);
            let shown = machine.terminal(&machine.default_path(), r#"bash < "$INSTALLER""#);
            machine.has_the_binary(&shown);
            assert!(shown.contains("Reading package lists"), "{shown}");
            let as_root = machine.read("as-root");
            for packages in ["git", system.for_the_build] {
                assert!(system.installs(packages, &as_root), "{packages}: {as_root}");
            }
        }
    }
}

#[test]
fn root_installs_packages_without_sudo() {
    let machine = Machine::new();
    machine.script("bin/id", ID_OF_ROOT);
    machine.script("bin/sudo", REFUSES);
    machine.script("bin/apt-get", PACKAGE_MANAGER);
    machine.script("packages/git/bin/git", GIT);
    let command = r#"IS_ROOT=yes bash < "$INSTALLER""#;
    let shown = machine.terminal(&machine.default_path(), command);
    machine.has_the_binary(&shown);
}

#[test]
fn whoever_called_sudo_or_doas_is_told_who_finds_the_command() {
    let for_root_only = |tool| {
        format!(
            "! tlsfp is installed for root only; to use it as newcomer, \
             run the installer again without {tool}\n  If a terminal of root does not find it, run:"
        )
    };
    let installed = |hint| format!("tlsfp is installed. {hint}");
    let your_terminal = installed("If your terminal does not find it, run:");
    let this_terminal = installed("This terminal does not find it yet; open a new one, or run:");
    for (caller, prefix, said) in [
        ("SUDO_USER=newcomer", "home/tools", for_root_only("sudo")),
        ("DOAS_USER=newcomer", "home/tools", for_root_only("doas")),
        ("SUDO_USER=newcomer", "tools", your_terminal),
        ("SUDO_USER=root", "home/tools", this_terminal),
    ] {
        let machine = Machine::new();
        machine.script("bin/id", ID_OF_ROOT);
        let option = format!(r#"--prefix "$MACHINE/{prefix}""#);
        let shown = machine.instead_of_installing(caller, &option, "path_hint");
        let bin = machine.path(prefix).join("bin");
        let expected = format!(
            "\n  {said}\n    export PATH=\"{}:$PATH\"\n\n",
            path_str(&bin)
        );
        assert_eq!(shown, expected, "{caller}, {prefix}");

        machine.script("other/tlsfp", ANOTHER_COPY);
        let finds_another = format!(r#"{caller} PATH="$MACHINE/other:$PATH""#);
        let shown = machine.instead_of_installing(&finds_another, &option, "path_hint");
        let other = path_str(&machine.path("other/tlsfp")).to_owned();
        let named = shown.contains(&format!("still runs {other}; "));
        assert_eq!(
            named,
            !shown.contains("for root only"),
            "{caller}, {prefix}: {shown}"
        );

        machine.script(&format!("{prefix}/bin/tlsfp"), ANOTHER_COPY);
        let finds_it = format!(r#"{caller} PATH="$MACHINE/{prefix}/bin:$PATH""#);
        let shown = machine.instead_of_installing(&finds_it, &option, "path_hint");
        assert_eq!(shown, "\n  tlsfp is ready.\n\n", "{caller}, {prefix}");
    }
}

#[test]
fn whoever_installs_for_everybody_is_told_that_the_database_is_not() {
    let note = "! the intelligence database is there for root only; \
                for one of your own, run: tlsfp intel seed\n";
    for (caller, prefix, is_told) in [
        ("SUDO_USER=newcomer", "tools", true),
        ("SUDO_USER=newcomer", "home/tools", false),
        ("", "tools", false),
    ] {
        let machine = Machine::new();
        machine.script("bin/id", ID_OF_ROOT);
        let option = format!(r#"--prefix "$MACHINE/{prefix}""#);
        let shown = machine.instead_of_installing(caller, &option, "next_steps");
        assert_eq!(shown.contains(note), is_told, "{caller}, {prefix}: {shown}");
    }
}

#[test]
fn a_command_for_root_starts_with_what_the_caller_became_root_with() {
    for becomes_root in ["sudo", "doas"] {
        let machine = Machine::new();
        machine.script("bin/id", ID_OF_ROOT);
        machine.script("bin/setcap", REFUSES);
        let caller = format!("{}_USER=newcomer", becomes_root.to_uppercase());
        let shown = machine.instead_of_installing(&caller, "", "live_hint; grant_live");
        let (setcap, binary) = (
            machine.path("bin/setcap"),
            machine.cargo_bin().join("tlsfp"),
        );
        let (setcap, binary) = (path_str(&setcap), path_str(&binary));
        let grant = format!("{becomes_root} {setcap} cap_net_raw=eip {binary}\n");
        for said in [
            format!("or grant now:  {grant}"),
            format!("Grant it later with:\n  !   {grant}"),
            format!("as root:\n  !   {becomes_root} {binary} live --db "),
        ] {
            assert!(shown.contains(&said), "{said}: {shown}");
        }
    }
}

const HOME_OF_SOMEBODY_ELSE: &str = "/usr";

fn is_root(machine: &Machine) -> bool {
    let owner = |folder: &Path| fs::metadata(folder).unwrap().uid();
    owner(machine.root.path()) == owner(Path::new(HOME_OF_SOMEBODY_ELSE))
}

#[test]
fn an_installation_into_a_home_that_sudo_kept_is_refused() {
    let machine = Machine::new();
    if is_root(&machine) {
        return;
    }
    // Whatever goes wrong here, nothing may be written to the real home of the user
    machine.script("bin/mkdir", REFUSES);
    for (caller, option, tool) in [
        ("SUDO_USER", "", "sudo"),
        ("DOAS_USER", "", "doas"),
        ("SUDO_USER", "--prefix=~", "sudo"),
    ] {
        let command =
            format!(r#"HOME={HOME_OF_SOMEBODY_ELSE} {caller}=newcomer bash "$INSTALLER" {option}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        assert!(shown.ends_with(&asks_to_go_without(tool)), "{shown}");
    }
}

fn asks_to_go_without(tool: &str) -> String {
    format!(
        "  x run this as newcomer, without {tool}; \
         it asks for the rights of root where it needs them\nx install failed\n"
    )
}

#[test]
fn an_installation_by_root_into_a_folder_of_somebody_else_is_refused_after_sudo() {
    let machine = Machine::new();
    if is_root(&machine) {
        return;
    }
    machine.script("bin/mkdir", REFUSES);
    machine.script("bin/id", ID_OF_ROOT);
    for (environment, option) in [
        ("", format!("--prefix {HOME_OF_SOMEBODY_ELSE}/new")),
        (
            &*format!("CARGO_HOME={HOME_OF_SOMEBODY_ELSE}/cargo"),
            String::new(),
        ),
    ] {
        let command = format!(r#"{environment} SUDO_USER=newcomer bash "$INSTALLER" {option}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        assert!(shown.ends_with(&asks_to_go_without("sudo")), "{shown}");
    }
}

#[test]
fn everybody_can_run_what_root_installs_for_them() {
    for (id, prefix, expected) in [
        (ID_OF_ROOT, "new/tools", 0o755),
        (ID_OF_ROOT, "home/new/tools", 0o700),
        (ID, "new/tools", 0o700),
    ] {
        let machine = Machine::new();
        machine.script("bin/id", id);
        let command = format!(
            r#"umask 077; SUDO_USER=newcomer bash "$INSTALLER" --prefix "$MACHINE/{prefix}""#
        );
        let shown = machine.terminal(&machine.default_path(), &command);
        for part in ["", "/bin", "/bin/tlsfp"] {
            let path = machine.path(&format!("{prefix}{part}"));
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, expected, "{}: {shown}", path_str(&path));
        }
    }
}

#[test]
fn no_folder_that_sudo_kept_is_used() {
    const SHOWS_THE_FOLDERS: &str = r#"
zsh_dir="$(folder_of_zshrc)"
bash -c 'printf "%s:" "$HOME"'
echo "$HOME:$CACHE_DIR:$CONFIG_DIR:$DATA_DIR:$zsh_dir:${CARGO_HOME-}:${RUSTUP_HOME-}""#;
    let machine = Machine::new();
    if is_root(&machine) {
        return;
    }
    let own = machine.terminal(&machine.default_path(), "unset HOME; echo ~");
    let (own, theirs) = (own.trim_end(), HOME_OF_SOMEBODY_ELSE);
    let mine = machine.path("home");
    let mine = path_str(&mine);
    let uses_none = |home: &str| {
        format!("{home}:{home}:{home}/.cache:{home}/.config:{home}/.local/share:{home}::\n")
    };
    let uses_all = |home: &str, kept: &str| {
        format!("{home}:{home}:{kept}/1:{kept}/2:{kept}/3:{kept}:{kept}/4:{kept}/5\n")
    };
    for (id, caller, home, folder, expected) in [
        (ID, "SUDO_USER=newcomer", theirs, theirs, uses_none(own)),
        (ID, "DOAS_USER=newcomer", theirs, theirs, uses_none(own)),
        (ID, "SUDO_USER=newcomer", mine, theirs, uses_none(mine)),
        (ID_OF_ROOT, "", mine, theirs, uses_none(mine)),
        (ID, "SUDO_USER=newcomer", mine, mine, uses_all(mine, mine)),
        (ID, "", theirs, theirs, uses_all(theirs, theirs)),
    ] {
        machine.script("bin/id", id);
        let environment = format!(
            "HOME={home} {caller} XDG_CACHE_HOME={folder}/1 XDG_CONFIG_HOME={folder}/2 \
             XDG_DATA_HOME={folder}/3 ZDOTDIR={folder} CARGO_HOME={folder}/4 RUSTUP_HOME={folder}/5"
        );
        let folders =
            machine.instead_of_installing(&environment, "--prefix tools", SHOWS_THE_FOLDERS);
        assert_eq!(folders, expected, "{environment}");
    }
}

#[test]
fn nobody_becomes_root_when_nothing_is_missing() {
    let machine = Machine::new();
    machine.script("bin/sudo", SUDO);
    machine.script("bin/apt-get", PACKAGE_MANAGER);
    machine.script("bin/cc", "\n");
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    machine.has_the_binary(&shown);
    assert_eq!(machine.read("as-root"), "", "{shown}");
}

#[test]
fn a_second_run_from_the_web_brings_the_clone_up_to_date() {
    let install = r#"bash < "$INSTALLER""#;
    let machine = Machine::new();
    machine.script("bin/git", GIT);
    machine.terminal(&machine.default_path(), install);
    let shown = machine.terminal(&machine.default_path(), install);
    let clone = machine.path("home/.cache/tlsfp-src");
    let update = format!("-C {} pull --ff-only --quiet", path_str(&clone));
    let commands = machine.read("git-commands");
    let after_the_first_run: Vec<&str> = commands.lines().skip(1).collect();
    assert_eq!(after_the_first_run, [update], "{shown}");
    assert_eq!(machine.read("builds").lines().count(), 2, "{shown}");
}

#[test]
fn a_clone_that_cannot_be_updated_is_used_as_it_is() {
    let install = r#"bash < "$INSTALLER""#;
    let machine = Machine::new();
    machine.script("bin/git", GIT);
    machine.terminal(&machine.default_path(), install);
    machine.script("bin/git", REFUSES);
    let shown = machine.terminal(&machine.default_path(), install);
    assert!(shown.contains("using existing clone"), "{shown}");
    assert_eq!(machine.read("builds").lines().count(), 2, "{shown}");
}

/// git takes what is left of an interrupted clone for one that is up to date, without
/// a file in it.
#[test]
fn a_clone_that_was_interrupted_is_replaced() {
    let machine = Machine::new();
    machine.script("bin/git", GIT);
    fs::create_dir_all(machine.path("home/.cache/tlsfp-src/.git")).unwrap();
    let shown = machine.terminal(&machine.default_path(), r#"bash < "$INSTALLER""#);
    machine.has_the_binary(&shown);
}

fn with_notes_in_the_clone(git: &str) -> (Machine, PathBuf) {
    let machine = Machine::new();
    machine.script("bin/git", git);
    let clone = machine.path("home/.cache/tlsfp-src");
    fs::create_dir_all(&clone).unwrap();
    fs::write(clone.join("notes"), "mine").unwrap();
    (machine, clone)
}

#[test]
fn a_clone_in_which_somebody_worked_is_kept() {
    let (machine, clone) = with_notes_in_the_clone(GIT);
    let shown = machine.terminal(&machine.default_path(), r#"bash < "$INSTALLER""#);
    machine.has_the_binary(&shown);
    let (_, said) = shown
        .split_once("It is kept as ")
        .unwrap_or_else(|| panic!("{shown}"));
    let (kept, _) = said.split_once(", and a new clone").unwrap();
    let day_and_time = kept.strip_prefix(&format!("{}.20", path_str(&clone)));
    assert_eq!(day_and_time.map(str::len), Some(13), "{shown}");
    assert_eq!(
        fs::read_to_string(Path::new(kept).join("notes")).unwrap(),
        "mine"
    );
    assert!(!clone.join("notes").exists(), "{shown}");
}

#[test]
fn a_clone_stays_where_it_is_until_there_is_a_new_one() {
    let (machine, clone) = with_notes_in_the_clone(REFUSES);
    let shown = machine.terminal(&machine.default_path(), r#"bash < "$INSTALLER""#);
    assert!(shown.contains("clone failed from"), "{shown}");
    assert_eq!(fs::read_to_string(clone.join("notes")).unwrap(), "mine");
}

#[test]
fn a_clone_gets_the_line_ends_of_the_repository() {
    let machine = Machine::new();
    machine.script("bin/git", GIT);
    let shown = machine.terminal(&machine.default_path(), r#"bash < "$INSTALLER""#);
    let commands = machine.read("git-commands");
    assert!(
        commands.starts_with("clone -c core.autocrlf=false "),
        "{commands}{shown}"
    );
}

#[test]
fn a_data_folder_that_cannot_be_written_is_named_with_two_ways_out() {
    let machine = Machine::new();
    let taken = machine.path("home/.local/share/tlsfp");
    fs::create_dir_all(taken.parent().unwrap()).unwrap();
    fs::write(&taken, "").unwrap();
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    let end = format!(
        "  x cannot write to {}; give the folder back to your user or set XDG_DATA_HOME\n\
         x install failed\n",
        path_str(&taken)
    );
    assert!(shown.ends_with(&end), "{shown}");
}

/// The cargo that rustup installs does not start on Alpine without a library that
/// comes with the compiler.
#[test]
fn the_compiler_is_there_before_rust_is() {
    let machine = Machine::new();
    machine.script("bin/sudo", SUDO);
    machine.script("bin/apt-get", PACKAGE_MANAGER);
    machine.script("packages/build-essential/bin/cc", "\n");
    let needs_a_compiler = "\ncommand -v cc > /dev/null || exit 127";
    machine.script("cargo", &format!("{needs_a_compiler}{CARGO}"));
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    machine.has_the_binary(&shown);
}

/// Debian has setcap in /usr/sbin, which is on the PATH of root and not on that
/// of anybody else.
#[test]
fn live_capture_is_granted_with_a_setcap_that_is_not_on_the_path() {
    for becomes_root in ["sudo", "doas"] {
        let machine = Machine::new();
        machine.script(&format!("bin/{becomes_root}"), SUDO);
        machine.script("sbin/setcap", SETCAP);
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER" --live"#);
        let granted = fs::read_to_string(machine.path("granted")).unwrap_or_default();
        let binary = machine.cargo_bin().join("tlsfp");
        let expected = format!("cap_net_raw=eip {}\n", path_str(&binary));
        assert_eq!(granted, expected, "{shown}");
        assert!(shown.contains("live capture enabled"), "{shown}");
    }
}

#[test]
fn whoever_may_not_become_root_gets_the_command_that_grants_live_capture() {
    for becomes_root in ["sudo", "doas"] {
        let machine = Machine::new();
        machine.script(&format!("bin/{becomes_root}"), REFUSES);
        machine.script("sbin/setcap", SETCAP);
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER" --live"#);
        let (setcap, binary) = (
            machine.path("sbin/setcap"),
            machine.cargo_bin().join("tlsfp"),
        );
        let grant = format!(
            "later with:\n  !   {becomes_root} {} cap_net_raw=eip {}\n",
            path_str(&setcap),
            path_str(&binary)
        );
        assert!(shown.contains(&grant), "{shown}");
        assert!(!shown.contains("installing setcap"), "{shown}");
    }
}

#[test]
fn a_binary_that_a_capability_would_stop_goes_without_it() {
    let machine = Machine::new();
    machine.script("bin/sudo", SUDO);
    machine.script("sbin/setcap", SETCAP_IN_A_CONTAINER);
    let command = r#"bash "$INSTALLER" --live && echo went well"#;
    let shown = machine.terminal(&machine.default_path(), command);
    assert!(shown.ends_with("went well\n"), "{shown}");
    assert!(shown.contains("live capture will not run here"), "{shown}");
    let version = machine.terminal(&machine.path_with_the_command(), "tlsfp --version");
    assert!(version.starts_with("tlsfp "), "{version}");
}

#[test]
fn live_capture_gets_setcap_from_the_package_that_has_it() {
    for system in &SYSTEMS {
        let machine = Machine::new();
        machine.script("bin/sudo", SUDO);
        machine.script(&format!("bin/{}", system.package_manager), PACKAGE_MANAGER);
        machine.script(
            &format!("packages/{}/sbin/setcap", system.with_setcap),
            SETCAP,
        );
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER" --live"#);
        assert!(shown.contains("live capture enabled"), "{shown}");
    }
}

/// Under sudo a command is looked up on the PATH of root, and the default
/// database is the one of root, which nobody has filled.
#[test]
fn a_command_for_root_names_the_binary_and_the_database_when_it_is_pasted() {
    const INSTALL: &str = r#"XDG_DATA_HOME="$HOME/my data" bash "$INSTALLER" --prefix "my tools""#;
    for becomes_root in ["sudo", "doas"] {
        let machine = Machine::new();
        let binary = machine.path("home/my tools/bin/tlsfp");
        let database = machine.path("home/my data/tlsfp/intel.db");
        let (binary, database) = (path_str(&binary), path_str(&database));
        machine.script("bin/setcap", REFUSES);
        let setcap = machine.path("bin/setcap");
        let grant = vec![path_str(&setcap), "cap_net_raw=eip", binary];
        let capture = |interface| vec![binary, "live", "--db", database, "--intel", interface];
        for (system, option, expected) in [
            ("Linux", "", vec![grant.clone()]),
            ("Linux", "--live", vec![grant.clone(), capture("any")]),
            ("Darwin", "", vec![capture("en0")]),
            ("Darwin", "--live", vec![capture("en0")]),
        ] {
            let program = format!("bin/{becomes_root}");
            machine.script("bin/uname", &uname(system, "arm64"));
            machine.script(&program, SUDO);
            let command = format!("{INSTALL} {option}");
            let shown = machine.terminal(&machine.default_path(), &command);
            assert!(Path::new(database).is_file(), "{shown}");

            machine.script(&program, SHOWS_ITS_ARGUMENTS);
            let start = format!("{becomes_root} ");
            let pasted: Vec<String> = shown
                .lines()
                .filter_map(|line| line.rsplit_once(&start))
                .map(|(_, rest)| machine.terminal(&machine.default_path(), &(start.clone() + rest)))
                .collect();
            let arguments: Vec<Vec<&str>> =
                pasted.iter().map(|got| got.lines().collect()).collect();
            assert_eq!(arguments, expected, "{shown}");
        }
    }
}

#[test]
fn a_command_that_only_root_can_run_says_so_where_sudo_is_missing() {
    let machine = Machine::new();
    machine.script("bin/setcap", REFUSES);
    let (setcap, binary) = (
        machine.path("bin/setcap"),
        machine.cargo_bin().join("tlsfp"),
    );
    let (setcap, binary) = (path_str(&setcap), path_str(&binary));
    for (id, option, said) in [
        (ID, "", "Grant it as root with:  "),
        (ID, "--live", "later as root with:\n  !   "),
        (ID_OF_ROOT, "", "or grant now:  "),
        (ID_OF_ROOT, "--live", "later with:\n  !   "),
    ] {
        machine.script("bin/id", id);
        let command = format!(r#"bash "$INSTALLER" {option}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        let grant = format!("{said}{setcap} cap_net_raw=eip {binary}\n");
        assert!(shown.contains(&grant), "{shown}");
        let sent_back = last_lines(&shown).contains("run the installer again with --live");
        assert_eq!(sent_back, (id, option) == (ID_OF_ROOT, ""), "{shown}");
    }
}

#[test]
fn nobody_is_told_to_run_a_setcap_that_is_missing() {
    let machine = Machine::new();
    let binary = machine.cargo_bin().join("tlsfp");
    let database = machine.path("home/.local/share/tlsfp/intel.db");
    let capture = format!(
        "{} live --db {} --intel any",
        path_str(&binary),
        path_str(&database)
    );
    for (id, option, said) in [
        (ID, "", format!("live capture needs root: {capture}\n")),
        (
            ID,
            "--live",
            format!("live capture as root:\n  !   {capture}\n"),
        ),
        (ID_OF_ROOT, "", "installer again with --live\n".to_owned()),
    ] {
        machine.script("bin/id", id);
        let command = format!(r#"bash "$INSTALLER" {option}"#);
        let shown = machine.terminal(&machine.default_path(), &command);
        assert!(shown.contains(&said), "{shown}");
        assert!(!shown.contains("cap_net_raw"), "{shown}");
    }
}

#[test]
fn the_recipes_are_mentioned_to_whoever_can_run_them() {
    for (just, cargo, mentioned) in [
        (Some(JUST), Some(CARGO), true),
        (Some(JUST_OF_UBUNTU), Some(CARGO), false),
        (Some(JUST), None, false),
        (None, Some(CARGO), false),
    ] {
        let machine = Machine::new();
        for (name, body) in [("bin/just", just), ("bin/cargo", cargo)] {
            if let Some(body) = body {
                machine.script(name, body);
            }
        }
        let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
        let hint = last_lines(&shown)
            .lines()
            .find_map(|line| line.split_once("dev commands:"));
        assert_eq!(hint.is_some(), mentioned, "{shown}");
        if let Some((_, command)) = hint {
            let recipes = machine.terminal(&machine.default_path(), command);
            assert_eq!(recipes, "Available recipes\n", "{command}");
        }
    }
}

#[test]
fn the_recipes_are_not_mentioned_to_somebody_who_cannot_open_the_clone() {
    for (id, caller, clone, mentioned) in [
        (ID_OF_ROOT, "SUDO_USER=newcomer", "home/clone", false),
        (ID_OF_ROOT, "SUDO_USER=newcomer", "clone", true),
        (ID_OF_ROOT, "SUDO_USER=root", "home/clone", true),
        (ID, "SUDO_USER=newcomer", "home/clone", true),
    ] {
        let machine = Machine::new();
        machine.script("bin/id", id);
        machine.script("bin/just", JUST);
        machine.script("bin/cargo", CARGO);
        fs::create_dir(machine.path(clone)).unwrap();
        fs::write(machine.path(clone).join("justfile"), "").unwrap();
        let commands = format!(r#"cd "$MACHINE/{clone}"; next_steps"#);
        let shown = machine.instead_of_installing(caller, "", &commands);
        let hint = shown.contains("dev commands:");
        assert_eq!(hint, mentioned, "{caller}, {clone}: {shown}");
    }
}

#[test]
fn a_cargo_that_is_too_old_is_not_used() {
    let machine = Machine::new();
    machine.script("bin/cargo", OLD_CARGO);
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    machine.has_the_binary(&shown);
    assert!(shown.contains("cargo 1.97.0"), "{shown}");
}

/// A machine that has rustup already gets a new toolchain and keeps its default.
#[test]
fn a_toolchain_that_is_too_old_is_left_alone() {
    let machine = Machine::new();
    machine.script("old-cargo", OLD_CARGO);
    machine.script("bin/cargo", CARGO_OF_RUSTUP);
    machine.script("bin/rustup", RUSTUP_COMMAND);
    machine.script("rustup.sh", "\nexit 1\n");
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    machine.has_the_binary(&shown);

    let version = machine.terminal(&machine.default_path(), "cargo --version");
    assert_eq!(version, "cargo 1.75.0\n");
}

#[test]
fn no_build_is_started_with_a_rust_that_cannot_finish_it() {
    let machine = Machine::new();
    machine.script("bin/cargo", OLD_CARGO);
    machine.script("cargo", OLD_CARGO);
    let shown = machine.terminal(&machine.default_path(), r#"bash "$INSTALLER""#);
    assert!(!shown.contains("edition2024"), "{shown}");
    for said in ["1.75.0", env!("CARGO_PKG_RUST_VERSION")] {
        assert!(shown.contains(said), "{shown}");
    }
}
