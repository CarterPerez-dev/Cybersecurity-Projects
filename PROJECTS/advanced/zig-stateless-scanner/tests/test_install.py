"""
©AngelaMos | 2026
test_install.py

Tests for install.sh and uninstall.sh, which run in a temporary home

Sandbox makes that home, and a PATH with stand-ins for curl, git, zig, doas, apt-get
and more, so nothing is downloaded or installed. Every BASH_ENV file that a test
writes for a whole script has to begin with KEEP_HOME, which makes HOME read-only.
Where sudo kept the home of somebody else, install.sh can switch to the real home of
its user, and a test would go on in there.

Tests:
  Building - releases, compilers, clones, Ctrl-C, folders of somebody else
  Setup - capabilities, the PATH of each shell, --prefix, and runs with sudo
  Removal - what uninstall.sh deletes, and what it only names

Connects to:
  install.sh, uninstall.sh - piped into bash, the way curl does it
  netlab.py - SBIN, the folders where setcap can be
"""

import glob
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest

import netlab


PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUBDIR = "PROJECTS/advanced/zig-stateless-scanner"
CLONE = ".cache/zingela-src"
INSTALLED = ".local/bin/zingela"
TOOLS = (
    "awk bash basename cat chmod cp cut date dirname grep head id install mkdir mktemp mv rm "
    "sed sha256sum sort tar tr uname"
).split()
TIME_LIMIT = 60
SECONDS_PER_DAY = 24 * 60 * 60
SETCAP = shutil.which("setcap", path = netlab.SBIN)
NO_SUCH_FOLDER = "/no/such/folder"
OF_SOMEBODY_ELSE = "/usr"
OWNER_OF_A_FOLDER = ["stat", "-Lc", "%U", OF_SOMEBODY_ELSE]
SOMEBODY_ELSE = subprocess.check_output(OWNER_OF_A_FOLDER, text = True).strip()
KEEP_HOME = "readonly HOME\n"
LAST_LINE = "main </dev/null\n"
SHOW_FOLDERS = (
    'CACHE_DIR="$CACHE_DIR" CONFIG_DIR="$CONFIG_DIR" INSTALL_DIR="$INSTALL_DIR" /usr/bin/env'
)

GIT = f"""
[ -d "$PWD" ] || exit 128
case "$*" in *" pull "*) echo 0.0.1 > "$2/{SUBDIR}/build.zig" ;; esac
[ "$1" = clone ] || exit 0
for destination; do :; done
[ ! -e "$destination" ] || exit 128
case "$*" in *" --sparse "*) ;; *) mkdir -p "$destination/PROJECTS/beginner" ;; esac
case "$*" in *" core.autocrlf=false "*) end= ;; *) end=$'\\r' ;; esac
mkdir -p "$destination/.git" "$destination/{SUBDIR}"
cd "$destination/{SUBDIR}"
echo "    .name = .zingela,$end" > build.zig.zon
echo > build.zig
"""

INTERRUPTED_GIT = GIT.replace("echo > build.zig", "kill -KILL $PPID")
GIT_THAT_ONLY_MAKES_WHOLE_CLONES = f"""
case "$*" in *" sparse-checkout "*) exit 1 ;; esac
{GIT}"""

APT = """
echo "Hit:1 http://deb.debian.org/debian trixie InRelease"
echo "Reading package lists..."
[ "$1" = install ] || exit 0
for package; do
    [ -e "$HOME/$package" ] || continue
    cp "$HOME/$package" "${0%/*}/$package"
    echo "Setting up $package ..."
done
"""
APT_WITH_A_BROKEN_PACKAGE = f"{APT}exit 100"
TAR_THAT_NEEDS_XZ = f"""
[ -e "${{0%/*}}/xz-utils" ] || exit 2
exec {shutil.which("tar")} "$@"
"""

ID = 'case "$1" in -un) echo {} ;; UNKNOWN) exit 1 ;; *) echo {} ;; esac'
OWNER = ID.format("owner", 1000)
ROOT = ID.format("root", 0)
CHOWN = 'printf "%s\\n" "$@"'
STAT = f"""
case ":$THEIRS:$SHARED:" in *":${{!#}}:"*) echo "${{OWNER:-root}}"; exit ;; esac
exec {shutil.which("stat")} "$@"
"""
GETENT = """
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::${0%/bin/*}/newcomer:/bin/bash"
"""

DOAS = """
echo "$*" >> "$HOME/doas.log"
exec "$@"
"""

TAKES_CTRL_C_FOR_ITSELF = "trap '' INT; kill -INT 0"
DOAS_AT_ITS_PASSWORD = f"""
echo "$*" >> "$HOME/doas.log"
{TAKES_CTRL_C_FOR_ITSELF}
exit 1
"""

STOPPED_RM = f"""
kill $$
exec {shutil.which("rm")} "$@"
"""

RM_THAT_KEEPS_FOLDERS = f"""
[ "$1" != -rf ] || {{ echo "rm: cannot remove '$2': Permission denied" >&2; exit 1; }}
exec {shutil.which("rm")} "$@"
"""

STOPPING_ZIG = """
if [ "$1" = version ]; then echo 0.17.1; else kill -"$SIGNAL" $PPID; fi
"""
FAILING_ZIG = 'if [ "$1" = version ]; then echo 0.17.1; else exit 1; fi'

SIGNAL_BEFORE_TRAP = f"""{KEEP_HOME}
trap() {{
    if [ -d "${{TMPDIR:-}}" ]; then unset -f trap; kill -"$SIGNAL" $$; fi
    builtin trap "$@"
}}
"""

STATUS_OF = {"HUP": 129, "INT": 130, "TERM": 143}

ZIG = """
if [ "$1" = version ]; then echo "${ZIG_VERSION:-0.17.1}"; exit 0; fi
[ -e build.zig ] && [ -d "$TMPDIR" ] && [ -z "$ZIG_LIB_DIR$ZIG_LIBC" ] || exit 1
out=zig-out cache=.zig-cache
while [ $# -gt 0 ]; do
    case "$1" in --prefix) out="$2" ;; --cache-dir) cache="$2" ;; esac
    shift
done
mkdir -p "$out/bin" "$cache" "${ZIG_GLOBAL_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zig}"
version="$(cat build.zig)"
printf '#!/bin/sh\\necho zingela %s\\n' "${version:-0.0.0}" > "$out/bin/zingela"
chmod +x "$out/bin/zingela"
"""

CUT_OFF_COPY = 'for target; do :; done; echo part > "$target"'
WAYS_TO_FAIL = {
    "x the new zingela does not start, so it was not installed": (
        "zig",
        ZIG.replace("echo zingela",
                    "exit 126; echo"),
    ),
    "x cannot write to ": ("install",
                           f"{CUT_OFF_COPY}; exit 1"),
    "x install failed": ("install",
                         f"{CUT_OFF_COPY}; kill $PPID"),
    "x cannot replace ": ("mv",
                          "exit 1"),
}

ZIG_FOLDER = f"zig-{os.uname().machine}-linux-0.17.1"
CURL_OF_A_SNAP = """
write_out=200
while [ $# -gt 1 ]; do
    case "$1" in -o) exit 23 ;; -w) write_out="$2"; shift ;; esac
    shift
done
trap 'printf %s "$write_out"' EXIT
"""
CURL = f"""{CURL_OF_A_SNAP}
case "$1" in *ziglang.org*) cat "$HOME/zig.tar" ;; *) exit 22 ;; esac
"""

RELEASE = f"""
case "$1" in
    *api.github.com*) echo '    "tag_name": "zingela-v1.0.0",' ;;
    */zingela-v1.0.0/zingela-{os.uname().machine}-linux-musl)
        printf '#!/bin/sh\\necho zingela 1.0.0\\n' ;;
    *) exit 22 ;;
esac
"""
CURL_WITH_A_RELEASE = f"{CURL_OF_A_SNAP}{RELEASE}"
WGET_WITH_A_RELEASE = f"""
[ "$1" = -qO ] || exit 2
exec > "$2"
shift 2
{RELEASE}"""

USABLE_ZIGS = ("0.17.1", "0.17.2", "0.17.10")
OTHER_ZIGS = (
    "0.16.0 0.17.0 0.17.2-dev.7+3f1a9c2b1 0.18.0-dev.1+3f1a9c2b1 0.18.0 0.170.1 1.17.1"
).split()

DF = "echo header\necho '- 0 0 0 - /nowhere'"
DF_IN_A_HOME_WITH_NOSUID = "echo header\necho 'proc 0 0 0 - /proc'"

FAKE_SETCAP = """
if [ "$1" = -r ]; then rm "$HOME/capabilities"; else echo "$1" > "$HOME/capabilities"; fi
"""

ZIG_FOR_A_CONTAINER = ZIG.replace(
    "echo zingela",
    '[ ! -e "$HOME/capabilities" ] || exit 126\\necho zingela',
)

ADVICE_FOR_ROOT = {
    "": "could not setcap (needs root). Enable raw scans without sudo via:",
    "--no-setcap": "skipping setcap (--no-setcap). For raw scans, run as root:",
}

FILES_FOR = {
    ".bashrc .profile": {".bashrc",
                         ".profile"},
    ".bash_profile .profile": {".bashrc",
                               ".bash_profile"},
    ".bash_login .profile": {".bashrc",
                             ".bash_login"},
    ".profile": {".bashrc",
                 ".profile"},
    "": {".bashrc",
         ".profile"},
}

LOGIN_SHELLS = ("sh", "ash", "dash", "ksh93", "mksh")
UNWRITABLE_FILES = {
    "bash": (".bashrc .profile",
             "add that line and open a new one"),
    **dict.fromkeys(LOGIN_SHELLS,
                    (".profile",
                     "add that line and log in again")),
}

USELESS_PREFIXES = {"file": "cannot write to {}", "tools": "{}/zingela is a folder"}

FOLDER_VARIABLES = (
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "ZDOTDIR",
    "ZIG_GLOBAL_CACHE_DIR",
)

SEVERAL_OWNERS = f"""{KEEP_HOME}
[() {{
    case $1:${{THEIRS-}}: in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${{SHARED-}}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}}
"""
FOLDERS_IN_THE_CACHE = ("zig", "zingela-src", "zingela-zig")
NEEDED_BACK = {
    "root sudo .local": "root: .local",
    "root sudo .cache": "root: .cache",
    "root sudo .local .local/bin .cache .cache/zig": "root: .local .cache",
    "root doas .cache/zingela-zig .cache/zig": "root: .cache/zig .cache/zingela-zig",
    f"root sudo {CLONE} .local/bin": f"root: .local/bin {CLONE}",
    f"root sudo {CLONE}/.git/objects/.theirs": f"somebody else: {CLONE}",
    "UNKNOWN sudo .local": "somebody else: .local",
    "root neither .local": "root: .local",
}
WHO_CAN_WRITE = {
    "root sudo USER": "with sudo",
    "root doas USER": "with doas",
    "root neither USER": "as root",
    "deploy sudo USER": "with sudo -u deploy",
    "deploy neither USER": "as deploy",
    "deploy neither SUDO_USER": "with sudo -u deploy",
    "deploy neither DOAS_USER": "with doas -u deploy",
    "UNKNOWN sudo USER": "",
    "UNKNOWN sudo SUDO_USER": "",
}
WITHOUT_A_NAME = "somebody without a name on this system"
ANOTHER_ONE = "choose another directory with --prefix\nx install failed\n"

PRIVATE = """zingela is installed for owner only; to use it as newcomer, run the \
installer again without {}
  ! if a terminal of owner does not find zingela, run:"""
HINTS_AFTER_SUDO = (
    ({
        "SUDO_USER": "newcomer"
    },
     ".local/bin",
     PRIVATE.format("sudo")),
    ({
        "DOAS_USER": "newcomer"
    },
     ".local/bin",
     PRIVATE.format("doas")),
    ({
        "SUDO_USER": "newcomer"
    },
     "",
     PRIVATE.format("sudo")),
    (
        {
            "SUDO_USER": "newcomer"
        },
        "../tools",
        "if your terminal does not find zingela, run:"
    ),
    (
        {
            "SUDO_USER": "owner"
        },
        ".local/bin",
        "this terminal does not find zingela yet; open a new one, or run:"
    ),
)

COPIES_OF_THE_CALLER = {
    "SUDO_USER=newcomer 0 tools .local/bin": True,
    "DOAS_USER=newcomer 0 tools .zingela/bin": True,
    "SUDO_USER=newcomer 0 tools bin": False,
    "SUDO_USER=newcomer 0 newcomer/.local/bin .local/bin": False,
    "SUDO_USER=newcomer 0 home/.local/bin .local/bin": False,
    "SUDO_USER=newcomer 1000 tools .local/bin": False,
    "SUDO_USER=stranger 0 tools .local/bin": False,
    "USER=newcomer 0 tools .local/bin": False,
}

ZSH = """
echo "a greeting of .zshenv"
ZDOTDIR="$HOME/settings of zsh"
eval "$2"
"""

FISH_FILE = ".config/fish/conf.d/zingela.fish"
FISH_LINE = 'contains -- "{0}" $PATH; or set -gx PATH "{0}" $PATH'
PATH_LINES = {
    'export PATH="{}:$PATH"': ".bashrc",
    FISH_LINE: FISH_FILE,
    'fish_add_path "{}"': FISH_FILE,
    "fish_add_path {}": FISH_FILE,
}

needs_folders_of_somebody_else = unittest.skipIf(
    os.stat(OF_SOMEBODY_ELSE).st_uid == os.geteuid(),
    "every folder belongs to this user"
)


class Sandbox(unittest.TestCase):
    """
    A home directory on a machine with a compiler, but without a network
    """
    def setUp(self):
        """
        Make the home, and a PATH with links to the tools and stand-ins for the rest
        """
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        self.bin = self.write("bin/.keep", "").removesuffix("/.keep")
        for tool in TOOLS:
            os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.stub("bin/curl", "exit 22")
        self.stub("bin/zig", ZIG)
        self.stub("bin/git", GIT)
        self.stub("bin/stat", STAT)
        self.stub("bin/chown", CHOWN)
        self.stub("bin/df", DF)
        self.let_scripts_hear_ctrl_c()

    def let_scripts_hear_ctrl_c(self):
        """
        Undo for the scripts that this process may have been told to ignore Ctrl-C
        """
        handler = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, handler)

    def write(self, name, text):
        """
        Write a file under the home directory and return its path
        """
        path = os.path.join(self.home, name)
        os.makedirs(os.path.dirname(path), exist_ok = True)
        with open(path, "w", encoding = "utf-8") as file:
            file.write(text)
        return path

    def read(self, name):
        """
        The lines of a file under the home directory
        """
        with open(os.path.join(self.home, name), encoding = "utf-8") as file:
            return file.read().splitlines()

    def stub(self, name, script):
        """
        Write an executable shell script under the home directory
        """
        path = os.path.join(self.home, name)
        if os.path.islink(path):
            os.remove(path)
        self.write(name, f"#!{shutil.which('bash')}\n{script}")
        os.chmod(path, 0o755)

    def names_in(self, folder):
        """
        What is in a folder under the home directory
        """
        return sorted(os.listdir(os.path.join(self.home, folder)))

    def write_a_clone(self, manifest):
        """
        Leave a clone in the cache in which somebody has worked
        """
        for name, text in {"build.zig.zon": manifest, "mine.txt": "mine"}.items():
            self.write(f"{CLONE}/{SUBDIR}/{name}", text)

    def needs_a_package(self, name, doas = DOAS):
        """
        Take a program away that an ordinary user can install with doas
        """
        path = os.path.join(self.bin, name)
        if os.path.exists(path):
            os.rename(path, os.path.join(self.home, name))
        self.stub("bin/apt-get", APT)
        self.stub("bin/id", "echo 1000")
        self.stub("bin/doas", doas)

    def leave_to_somebody_else(self, *folders, whose = "THEIRS"):
        """
        Make folders and return the settings under which bash calls them not its own
        """
        for folder in folders:
            os.makedirs(folder, exist_ok = True)
        startup = self.write("bin/several-owners", SEVERAL_OWNERS)
        return {"BASH_ENV": startup, whose: ":".join(folders)}

    def path_with(self, tool):
        """
        The PATH of a machine that has sudo, doas or neither
        """
        self.stub(f"has {tool}/{tool}", DOAS)
        return f"{self.bin}:{self.home}/has {tool}"

    def offer_a_compiler(self, zig = ZIG):
        """
        Leave a compiler to download in place of the one that is installed
        """
        os.remove(os.path.join(self.bin, "zig"))
        self.stub(f"mirror/{ZIG_FOLDER}/zig", zig)
        mirror = os.path.join(self.home, "mirror")
        shutil.make_archive(os.path.join(self.home, "zig"), "tar", mirror)
        self.stub("bin/curl", CURL)
        self.stub("bin/sha256sum", "cat > /dev/null")

    def bash(
        self,
        *args,
        prefix = (),
        stdin = None,
        home = "",
        cwd = "",
        umask = -1,
        **env
    ):
        """
        Start bash with a home that no script can leave for the one of the user
        """
        home = os.path.normpath(os.path.join(self.home, home))
        cwd = os.path.join(home, cwd)
        argv = [*prefix, os.path.join(self.bin, "bash"), *args]
        keep_home = self.write("bin/keep-home", KEEP_HOME)
        env = {
            "HOME": home,
            "PATH": self.bin,
            "SHELL": "/bin/bash",
            "BASH_ENV": keep_home,
        } | env
        env = {name: value for name, value in env.items() if value is not None}
        return subprocess.run(
            argv,
            stdin = stdin,
            cwd = cwd,
            env = env,
            umask = umask,
            capture_output = True,
            text = True,
            check = False,
            start_new_session = True,
            timeout = TIME_LIMIT
        )

    def pipe(self, script, *args, **kwargs):
        """
        Run a script of the project the way `curl ... | bash -s -- args` does
        """
        with open(os.path.join(PROJECT, script), "rb") as source:
            return self.bash("-s", "--", *args, stdin = source, **kwargs)

    def run_instead_of_main(self, script, commands, *args, **env):
        """
        Give all of a script but its last line to bash, and then other commands
        """
        with open(os.path.join(PROJECT, script), encoding = "utf-8") as file:
            text = file.read()
        self.assertTrue(text.endswith(LAST_LINE))
        text = text.removesuffix(LAST_LINE) + commands
        ran = self.bash("-c", text, script, *args, BASH_ENV = "", **env)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        return ran.stdout

    def install(self, *args, home = "", binary = INSTALLED, **kwargs):
        """
        Run the installer and check that it leaves a working binary
        """
        ran = self.pipe("install.sh", *args, home = home, **kwargs)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        installed = os.path.join(self.home, home, binary)
        self.assertTrue(os.access(installed, os.X_OK), ran.stderr)
        return ran

    def uninstall(self, *args, **env):
        """
        Run the uninstaller and check that it succeeds
        """
        ran = self.pipe("uninstall.sh", *args, **env)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        return ran


class Building(Sandbox):
    """
    The installer builds zingela and nothing else, with a compiler that can
    """
    def test_on_a_machine_that_has_git(self):
        self.install()

    def test_on_a_machine_that_has_to_install_git_first(self):
        os.rename(os.path.join(self.bin, "git"), os.path.join(self.home, "git"))
        self.stub("bin/apt-get", APT)
        self.assertIn("Setting up git", self.install().stderr)

    def test_on_a_machine_that_has_to_install_curl_first(self):
        os.remove(os.path.join(self.bin, "curl"))
        self.stub("curl", CURL_WITH_A_RELEASE)
        self.stub("bin/apt-get", APT)
        self.assertIn("installed prebuilt zingela-v1.0.0", self.install().stderr)

    def test_on_a_machine_that_has_to_install_tar_first(self):
        self.offer_a_compiler()
        os.rename(os.path.join(self.bin, "tar"), os.path.join(self.home, "tar"))
        self.stub("bin/apt-get", APT)
        self.assertIn("Setting up tar", self.install().stderr)

    def test_on_a_machine_that_can_neither_download_nor_install_anything(self):
        os.remove(os.path.join(self.bin, "curl"))
        shown = self.install().stderr
        self.assertIn("  ! no curl or wget to download a release", shown)

    def test_on_a_machine_with_another_package_that_cannot_be_configured(self):
        self.offer_a_compiler()
        for name in ("git", "tar"):
            os.remove(os.path.join(self.bin, name))
        self.stub("git", GIT)
        self.stub("tar", TAR_THAT_NEEDS_XZ)
        self.stub("xz-utils", "")
        self.stub("bin/apt-get", APT_WITH_A_BROKEN_PACKAGE)
        shown = self.install().stderr
        for name in ("git", "tar", "xz-utils"):
            self.assertIn(f"Setting up {name} ...\n", shown)

        os.remove(os.path.join(self.bin, "curl"))
        self.stub("curl", CURL_WITH_A_RELEASE)
        self.assertIn("installed prebuilt zingela-v1.0.0", self.install().stderr)

    def test_on_a_machine_that_has_doas_and_no_sudo(self):
        self.needs_a_package("git")
        self.install()
        self.assertIn("apt-get update -y", self.read("doas.log"))

    def test_on_a_machine_that_cannot_renew_its_package_lists(self):
        self.needs_a_package("git")
        self.stub("bin/apt-get", f'[ "$1" != update ] || exit 100\n{APT}')
        self.assertIn("apt update had errors; continuing", self.install().stderr)

    def test_what_a_killed_run_left_goes_after_a_day(self):
        os.symlink(shutil.which("find"), f"{self.bin}/find")
        old, new = (f".cache/zingela-build.{name}" for name in ("old", "new"))
        for folder in (old, new):
            self.write(f"{folder}/zig-out/part", "")
        two_days_ago = time.time() - 2 * SECONDS_PER_DAY
        os.utime(f"{self.home}/{old}", (two_days_ago, two_days_ago))
        self.install()
        left = [name for name in self.names_in(".cache") if "build" in name]
        self.assertEqual(left, [os.path.basename(new)])

    def test_as_root_without_asking_sudo(self):
        self.needs_a_package("git", "exit 1")
        self.stub("bin/id", "echo 0")
        self.install()

    def test_with_wget_where_there_is_no_curl(self):
        os.remove(os.path.join(self.bin, "curl"))
        self.stub("bin/wget", WGET_WITH_A_RELEASE)
        self.assertIn("installed prebuilt zingela-v1.0.0", self.install().stderr)

    def test_another_zig_project_is_left_alone(self):
        self.write("other/src/main.zig", "")
        self.write("other/build.zig", "")
        self.write("other/build.zig.zon", ".{\n    .name = .other,\n}\n")
        self.install(cwd = "other")
        self.assertNotIn("zig-out", os.listdir(os.path.join(self.home, "other")))

    def test_a_clone_is_built_where_it_is(self):
        self.write(f"clone/{SUBDIR}/build.zig", "")
        sources = ["build.zig", "build.zig.zon", "install.sh"]
        for name in sources[1 :]:
            shutil.copy(os.path.join(PROJECT, name), f"{self.home}/clone/{SUBDIR}")
        shutil.copy(os.path.join(PROJECT, "install.sh"), self.home)
        ways_to_start = (
            f"exec bash clone/{SUBDIR}/install.sh",
            f"cd clone; exec bash -s < {SUBDIR}/install.sh",
            f"cd clone/{SUBDIR}; exec bash -s < install.sh",
            f"cd clone/{SUBDIR}; exec bash ../../../../install.sh",
        )
        for command in ways_to_start:
            with self.subTest(command):
                ran = self.bash("-c", command, CDPATH = ".")
                self.assertEqual(ran.returncode, 0, ran.stderr)
                self.assertNotIn("zingela-src", self.names_in(".cache"))
                self.assertEqual(self.names_in(f"clone/{SUBDIR}"), sources)

    def test_a_clone_is_made_although_the_folder_it_starts_in_is_gone(self):
        command = 'mkdir gone; cd gone; rm -r ../gone; exec bash -s < "$0"'
        ran = self.bash("-c", command, os.path.join(PROJECT, "install.sh"))
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("zingela-src", self.names_in(".cache"))

    def test_an_update_builds_what_is_new_in_the_repository(self):
        for version in ("0.0.0", "0.0.1"):
            self.assertIn(f"+ zingela {version} -> ", self.install().stderr)

    def test_a_clone_that_cannot_be_updated_is_built_as_it_is(self):
        self.install()
        self.stub("bin/git", "exit 1")
        self.assertIn("pull failed; using existing clone", self.install().stderr)

    def test_a_repository_without_the_project_is_named(self):
        self.stub("bin/git", GIT.replace(".zingela", ".other"))
        ran = self.pipe("install.sh")
        self.assertEqual(ran.returncode, 1)
        self.assertIn(f"/Cybersecurity-Projects.git has no {SUBDIR}\n", ran.stderr)

    def test_a_clone_that_was_interrupted_is_made_again(self):
        self.stub("bin/git", INTERRUPTED_GIT)
        self.assertNotEqual(self.pipe("install.sh").returncode, 0)
        self.stub("bin/git", GIT)
        self.install()
        self.assertEqual(self.names_in(f"{CLONE}/PROJECTS"), ["advanced"])

    def test_a_clone_without_the_project_is_made_again(self):
        self.write(f"{CLONE}/.git/HEAD", "ref: refs/heads/main\n")
        self.install()

    def test_a_clone_in_which_the_project_was_renamed_is_kept(self):
        self.write_a_clone("    .name = .my_scanner,\n")
        self.stub("bin/git", "exit 128")
        self.assertNotEqual(self.pipe("install.sh").returncode, 0)
        self.assertEqual(self.read(f"{CLONE}/{SUBDIR}/mine.txt"), ["mine"])
        self.stub("bin/git", GIT)
        shown = self.install().stderr
        [kept] = glob.glob(f"{self.home}/{CLONE}.*")
        self.assertIn(
            f"{self.home}/{CLONE} is incomplete or was changed. It is kept as "
            f"{kept}, and a new clone takes its place\n",
            shown
        )
        self.assertEqual(self.read(f"{kept}/{SUBDIR}/mine.txt"), ["mine"])

    def test_a_clone_gets_the_line_ends_of_the_repository(self):
        for number, git in enumerate((GIT, GIT_THAT_ONLY_MAKES_WHOLE_CLONES)):
            with self.subTest(number):
                home = os.path.dirname(self.write(f"home{number}/.keep", ""))
                self.stub("bin/git", git)
                self.install(home = home)
                with open(f"{home}/{CLONE}/{SUBDIR}/build.zig.zon", "rb") as file:
                    self.assertEqual(file.read(), b"    .name = .zingela,\n")

    def test_a_clone_with_the_line_ends_of_windows_is_updated(self):
        self.write_a_clone("    .name = .zingela,\r\n")
        shown = self.install().stderr
        self.assertIn(f"updating cached clone at {self.home}/{CLONE}\n", shown)
        self.assertIn("+ zingela 0.0.1 -> ", shown)
        self.assertEqual(self.read(f"{CLONE}/{SUBDIR}/mine.txt"), ["mine"])

    def test_a_compiler_is_fetched_once_and_nothing_else_stays(self):
        self.offer_a_compiler()
        self.install(TMPDIR = NO_SUCH_FOLDER)
        self.assertEqual(self.names_in(".cache"), ["zingela-src", "zingela-zig"])
        self.stub("bin/curl", "exit 22")
        self.install()

    def test_a_compiler_with_another_checksum_is_not_started(self):
        os.remove(os.path.join(self.bin, "zig"))
        self.write("zig.tar", "")
        self.stub("bin/curl", CURL)
        ran = self.pipe("install.sh")
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("does not match its published checksum", ran.stderr)
        self.assertEqual(self.names_in(".cache"), ["zingela-src"])

    def test_a_compiler_that_fails_is_replaced_by_a_private_one(self):
        self.offer_a_compiler()
        for zig, env in (
            (FAILING_ZIG, {}),
            (ZIG, {"ZIG_LIB_DIR": NO_SUCH_FOLDER}),
            (ZIG, {"ZIG_LIBC": NO_SUCH_FOLDER}),
        ):
            with self.subTest(env):
                self.stub("bin/zig", zig)
                shown = self.install(**env).stderr
                self.assertIn(
                    "  ! the build with your Zig failed; "
                    "trying again with a private 0.17.1\n",
                    shown
                )
                self.assertEqual(
                    self.names_in(".cache"),
                    ["zingela-src",
                     "zingela-zig"]
                )

    def test_a_private_compiler_that_fails_as_well_ends_it(self):
        self.offer_a_compiler(FAILING_ZIG)
        self.stub("bin/zig", FAILING_ZIG)
        ran = self.pipe("install.sh")
        self.assertEqual(ran.returncode, 1)
        self.assertTrue(ran.stderr.endswith("  x the build failed\nx install failed\n"))
        self.assertNotIn(".local", self.names_in("."))

    def test_folders_of_the_home_that_it_needs_back_are_named_in_one_command(self):
        self.stub("bin/id", OWNER)
        for number, (case, answer) in enumerate(NEEDED_BACK.items()):
            owner, tool, *names = case.split()
            whose, needed = answer.split(": ")
            with self.subTest(case):
                home = f"{self.home}/home {number}"
                for name in FOLDERS_IN_THE_CACHE:
                    os.makedirs(f"{home}/.cache/{name}")
                theirs = [f"{home}/{name}" for name in names]
                env = self.leave_to_somebody_else(*theirs)
                env |= {"OWNER": owner, "PATH": self.path_with(tool)}
                ran = self.pipe("install.sh", home = home, **env)
                self.assertEqual(ran.returncode, 1)
                as_root = "as root:" if tool == "neither" else tool
                asked = (
                    f"  x parts of your home belong to {whose}. "
                    f"Run this installer again after:  {as_root} "
                )
                _, _, command = ran.stderr.partition(asked)
                command = command.removesuffix("x install failed\n")
                given = self.bash("-c", command).stdout.splitlines()
                paths = [f"{home}/{name}" for name in needed.split()]
                self.assertEqual(given, ["-R", "owner", *paths], ran.stderr)

    def test_a_private_compiler_needs_its_folder_and_all_of_its_cache(self):
        self.stub("bin/id", OWNER)
        self.offer_a_compiler()
        self.write("home/.keep", "")
        shutil.copy(f"{self.home}/zig.tar", f"{self.home}/home")
        args = {"home": "home", "XDG_CACHE_HOME": f"{self.home}/my cache"}
        self.install(**args)
        folder = f"{self.home}/my cache/zingela-zig"
        expected = (
            f"  x parts of {folder} belong to somebody else. Run this installer again "
            f"after:  as root: chown -R owner {self.home}/my\\ cache/zingela-zig\n"
            "x install failed\n"
        )
        for theirs in (folder, f"{folder}/cache/o/theirs"):
            with self.subTest(theirs):
                args |= self.leave_to_somebody_else(theirs)
                ran = self.pipe("install.sh", **args)
                self.assertEqual(ran.returncode, 1)
                self.assertTrue(ran.stderr.endswith(expected), ran.stderr)
        self.stub("bin/zig", ZIG)
        self.install(**args)

    def test_folders_that_it_can_do_without_do_not_stop_it(self):
        self.write("clone/build.zig", "")
        self.write("clone/build.zig.zon", "    .name = .zingela,\n")
        self.write_a_clone("    .name = .zingela,\n")
        os.chmod(self.write(f"{CLONE}/.git/read-only", ""), 0o400)
        os.symlink(OF_SOMEBODY_ELSE, f"{self.home}/{CLONE}/.git/link")
        for folder, cwd, whose in (
            (CLONE, "clone", "THEIRS"),
            (f"{CLONE}/{SUBDIR}/zig-out", "", "THEIRS"),
            (".cache/other", "", "THEIRS"),
            (".cache", "", "SHARED"),
            (f"{CLONE}/.git/objects", "", "SHARED"),
        ):
            with self.subTest(folder, whose = whose):
                folder = f"{self.home}/{folder}"
                env = self.leave_to_somebody_else(folder, whose = whose)
                self.install(cwd = cwd, **env)

    def test_a_link_is_not_named_because_chown_does_not_follow_it(self):
        link = f"{self.home}/.local"
        os.symlink(self.bin, link)
        ran = self.pipe("install.sh", **self.leave_to_somebody_else(link))
        self.assertEqual(ran.returncode, 1)
        told = f"  x cannot write to {link}/bin; choose another directory"
        self.assertIn(f"{told} with --prefix\nx install failed\n", ran.stderr)

    def test_nobody_is_told_to_use_sudo_because_the_home_is_not_theirs(self):
        ran = self.pipe("install.sh", **self.leave_to_somebody_else(self.home))
        self.assertEqual(ran.returncode, 1)
        told = f"  x cannot write to {self.home}/.local/bin; choose another"
        self.assertIn(f"{told} directory with --prefix\nx install failed\n", ran.stderr)

    def test_a_published_binary_needs_neither_a_compiler_nor_git(self):
        for tool in ("git", "zig"):
            os.remove(os.path.join(self.bin, tool))
        self.stub("bin/curl", CURL_WITH_A_RELEASE)
        ran = self.install(TMPDIR = NO_SUCH_FOLDER)
        self.assertIn("installed prebuilt zingela-v1.0.0", ran.stderr)
        self.assertEqual(self.names_in(".cache"), [])

    def test_a_relative_cache_folder_is_taken_from_where_it_starts(self):
        self.write("work/.keep", "")
        for caller in ("USER", "SUDO_USER"):
            with self.subTest(caller):
                env = {caller: "newcomer", "XDG_CACHE_HOME": f"cache of {caller}"}
                self.install(cwd = "work", **env)
                folders = self.names_in(f"work/cache of {caller}")
                self.assertEqual(folders, ["zig", "zingela-src"])

    def test_a_cache_folder_that_cannot_be_written_is_named(self):
        self.write(".cache", "")
        ran = self.pipe("install.sh")
        self.assertEqual(ran.returncode, 1)
        self.assertIn(f"cannot write to {self.home}/.cache; give", ran.stderr)

    def test_it_cleans_up_even_when_it_is_stopped_twice(self):
        self.stub("bin/curl", CURL_WITH_A_RELEASE)
        self.stub("bin/rm", STOPPED_RM)
        self.install()
        self.assertEqual(self.names_in(".cache"), [])

    def test_it_cleans_up_when_the_same_signal_comes_twice_in_a_row(self):
        self.stub("bin/zig", STOPPING_ZIG)
        env = {"BASH_ENV": self.write("signal", SIGNAL_BEFORE_TRAP)}
        for name, status in STATUS_OF.items():
            with self.subTest(name):
                ran = self.pipe("install.sh", SIGNAL = name, **env)
                self.assertEqual(ran.returncode, status, ran.stderr)
                self.assertEqual(self.names_in(".cache"), ["zingela-src"])

    def test_ctrl_c_while_git_is_installed_starts_no_clone(self):
        self.needs_a_package("git")
        self.stub("bin/apt-get", f"{APT}{TAKES_CTRL_C_FOR_ITSELF}")
        ran = self.pipe("install.sh")
        self.assertEqual(ran.returncode, STATUS_OF["INT"], ran.stderr)
        self.assertEqual(self.names_in(".cache"), [])

    def test_ctrl_c_while_zingela_is_built_installs_nothing(self):
        self.stub("bin/zig", f"{ZIG}{TAKES_CTRL_C_FOR_ITSELF}")
        ran = self.pipe("install.sh")
        self.assertEqual(ran.returncode, STATUS_OF["INT"], ran.stderr)
        self.assertNotIn(".local", self.names_in("."))

    def test_one_ctrl_c_at_a_password_is_enough(self):
        for name in ("git", "curl"):
            with self.subTest(name):
                self.needs_a_package(name, DOAS_AT_ITS_PASSWORD)
                self.write(f"without {name}/.keep", "")
                ran = self.pipe("install.sh", home = f"without {name}")
                self.assertEqual(ran.returncode, STATUS_OF["INT"], ran.stderr)
                asked = self.read(f"without {name}/doas.log")
                self.assertEqual(asked, ["apt-get update -y"])

    def test_only_a_compiler_of_the_same_release_is_used(self):
        for version in USABLE_ZIGS:
            with self.subTest(version):
                self.install(ZIG_VERSION = version)
        for version in OTHER_ZIGS:
            with self.subTest(version):
                self.write(f"{version}/.keep", "")
                ran = self.pipe("install.sh", home = version, ZIG_VERSION = version)
                self.assertNotEqual(ran.returncode, 0)
                self.assertIn("ziglang.org/download/0.17.1/", ran.stderr)
                self.assertNotIn(".local", os.listdir(os.path.join(self.home, version)))


class Setup(Sandbox):
    """
    After the installer, zingela starts by its name and may send raw frames
    """
    @unittest.skipUnless(SETCAP, "setcap is not installed")
    def test_the_capabilities_are_granted_when_setcap_is_not_on_the_path(self):
        self.assertIn("granted CAP_NET_RAW", self.install().stderr)
        installed = os.path.join(self.home, INSTALLED)
        self.assertTrue(os.getxattr(installed, "security.capability"))

    def test_capabilities_that_keep_zingela_from_starting_are_taken_away(self):
        self.stub("bin/setcap", FAKE_SETCAP)
        self.stub("bin/zig", ZIG_FOR_A_CONTAINER)
        ran = self.install()
        self.assertIn("does not let programs have CAP_NET_RAW", ran.stderr)
        self.assertNotIn("granted CAP_NET_RAW", ran.stderr)
        self.assertNotIn("capabilities", os.listdir(self.home))

    def test_capabilities_are_not_promised_where_the_kernel_ignores_them(self):
        self.stub("bin/df", DF_IN_A_HOME_WITH_NOSUID)
        self.stub("bin/setcap", FAKE_SETCAP)
        shown = self.install().stderr
        self.assertIn(
            "with the option nosuid, where capabilities have no effect",
            shown
        )
        self.assertNotIn("granted CAP_NET_RAW", shown)
        self.assertNotIn("capabilities", os.listdir(self.home))
        self.assertIn("zingela is ready.", shown)

    def test_setcap_counts_although_another_package_cannot_be_configured(self):
        self.stub("setcap", "")
        installs = f'{APT}cp "$HOME/setcap" "${{0%/*}}/setcap"\nexit 100'
        self.stub("bin/apt-get", installs)
        self.stub(INSTALLED, "")
        ask = 'PATH="$START_PATH"\ngrant_caps 2>&1'
        self.assertIn("+ granted CAP", self.run_instead_of_main("install.sh", ask))

    def test_a_user_without_sudo_learns_what_root_has_to_run(self):
        self.stub("bin/id", "echo 1000")
        self.stub("bin/setcap", "exit 1")
        command = f"setcap cap_net_raw,cap_net_admin=eip {self.home}/{INSTALLED}"
        for option, advice in ADVICE_FOR_ROOT.items():
            with self.subTest(option):
                shown = self.install(*option.split()).stderr
                self.assertIn(f"{advice}\n  !     {command}\n", shown)

    def test_it_says_how_to_scan_as_root_without_the_capabilities(self):
        self.needs_a_package("setcap", "exit 1")
        self.stub("bin/setcap", "")
        shown = self.install().stderr
        command = f"doas {self.home}/{INSTALLED} scan"
        self.assertIn(f"until then: run  {command}  as root, or use", shown)
        shown = self.pipe("install.sh", "--help").stderr
        self.assertIn('  sudo "$(command -v zingela)" scan ...\n', shown)

    def test_ctrl_c_at_the_capabilities_keeps_what_is_installed(self):
        for ending in ("exit 1", "trap - INT; kill -INT $$"):
            with self.subTest(ending):
                self.stub("bin/setcap", f"{TAKES_CTRL_C_FOR_ITSELF}\n{ending}")
                shown = self.install().stderr
                self.assertIn("could not setcap", shown)
                self.assertIn("zingela is ready.", shown)

    @needs_folders_of_somebody_else
    def test_nothing_goes_into_a_home_that_sudo_kept(self):
        self.stub("bin/id", OWNER)
        for caller, tool in {"SUDO_USER": "sudo", "DOAS_USER": "doas"}.items():
            for args in ([], ["--prefix=~"]):
                with self.subTest(tool, args = args):
                    env = {"HOME": OF_SOMEBODY_ELSE, caller: "newcomer"}
                    ran = self.pipe("install.sh", *args, **env)
                    self.assertEqual(ran.returncode, 1)
                    refusal = f"run this as newcomer, without {tool}; it asks"
                    self.assertIn(refusal, ran.stderr)
                    self.assertNotIn(".cache", self.names_in("."))

    def test_it_says_at_once_who_can_write_to_a_folder(self):
        folder = f"{self.home}/theirs"
        theirs = self.leave_to_somebody_else(folder)
        self.write("home/.keep", "")
        for case, how in WHO_CAN_WRITE.items():
            owner, tool, caller = case.split()
            with self.subTest(case):
                self.stub("bin/id", OWNER if caller == "USER" else ROOT)
                env = theirs | {"OWNER": owner, caller: "newcomer"}
                env["PATH"] = self.path_with(tool)
                args = ("--prefix", f"{folder}/new")
                ran = self.pipe("install.sh", *args, home = "home", **env)
                self.assertEqual(ran.returncode, 1)
                who = f"{owner}; run this {how} or" if how else f"{WITHOUT_A_NAME};"
                expected = f"  x {folder}/new belongs to {who} {ANOTHER_ONE}"
                self.assertTrue(ran.stderr.endswith(expected), ran.stderr)
                self.assertEqual(self.names_in("home"), [".keep"])

    def test_nobody_needs_sudo_for_a_folder_of_their_own(self):
        self.stub("bin/id", ROOT)
        theirs = self.leave_to_somebody_else(f"{self.home}/theirs")
        for caller, tool in {"SUDO_USER": "sudo", "DOAS_USER": "doas"}.items():
            with self.subTest(tool):
                env = theirs | {"OWNER": "newcomer", caller: "newcomer"}
                ran = self.pipe("install.sh", "--prefix", "theirs/new", **env)
                self.assertEqual(ran.returncode, 1)
                refusal = f"  x run this as newcomer, without {tool}; it asks for"
                self.assertTrue(ran.stderr.startswith(refusal), ran.stderr)

    @needs_folders_of_somebody_else
    def test_the_owner_of_a_folder_behind_a_link_is_named(self):
        link = f"{self.home}/link"
        os.symlink(OF_SOMEBODY_ELSE, link)
        self.write("home/.keep", "")
        belongs = f"  x {link} belongs to {SOMEBODY_ELSE}; run this "
        for user, caller in {ROOT: "SUDO_USER", OWNER: "USER"}.items():
            with self.subTest(caller):
                self.stub("bin/id", user)
                env = {caller: "newcomer"}
                ran = self.pipe("install.sh", "--prefix", link, home = "home", **env)
                self.assertEqual(ran.returncode, 1)
                self.assertIn(belongs, ran.stderr)

    def folders_used(self, script, home, folder, **env):
        """
        Tell which folders a script uses when every variable names the same one
        """
        env |= {"HOME": home} | dict.fromkeys(FOLDER_VARIABLES, folder)
        args = (SHOW_FOLDERS, "--prefix", f"{self.home}/tools")
        shown = self.run_instead_of_main(script, *args, **env)
        used = dict(line.split("=", 1) for line in shown.splitlines())
        names = ("HOME", "CACHE_DIR", "CONFIG_DIR", *FOLDER_VARIABLES)
        return {name: used[name] for name in names if name in used}

    @needs_folders_of_somebody_else
    def test_root_leaves_the_folders_that_sudo_kept(self):
        self.stub("bin/id", "echo 0")
        real_home = self.bash("-c", "unset HOME; echo ~", BASH_ENV = "").stdout.strip()
        for caller in ("SUDO_USER", "DOAS_USER", "USER"):
            for home in (OF_SOMEBODY_ELSE, self.home):
                with self.subTest(caller, home = home):
                    args = ("install.sh", home, f"{OF_SOMEBODY_ELSE}/new")
                    used = self.folders_used(*args, **{caller: "newcomer"})
                    if home != self.home and caller != "USER":
                        home = real_home
                    cache, config = f"{home}/.cache", f"{home}/.config"
                    expected = {"HOME": home, "CACHE_DIR": cache, "CONFIG_DIR": config}
                    self.assertEqual(used, expected)

    def test_the_home_is_found_where_nothing_names_it(self):
        home = self.bash("-c", "unset HOME; echo ~", BASH_ENV = "").stdout.strip()
        for script in ("install.sh", "uninstall.sh"):
            for named in (None, ""):
                with self.subTest(script, home = named):
                    shown = self.run_instead_of_main(script, SHOW_FOLDERS, HOME = named)
                    for line in (f"HOME={home}", f"INSTALL_DIR={home}/.local/bin"):
                        self.assertIn(line, shown.splitlines())

    def test_folders_that_nobody_kept_stay_in_use(self):
        names = ("CACHE_DIR", "CONFIG_DIR", *FOLDER_VARIABLES)
        for script in ("install.sh", "uninstall.sh"):
            for user, home, caller in (
                ("0", self.home, "SUDO_USER"),
                ("1000", OF_SOMEBODY_ELSE, "USER"),
            ):
                with self.subTest(script, user = user):
                    self.stub("bin/id", f"echo {user}")
                    args = (script, home, f"{home}/not/there/yet")
                    used = self.folders_used(*args, **{caller: "newcomer"})
                    expected = {"HOME": home} | dict.fromkeys(names, args[-1])
                    self.assertEqual(used, expected)

    def test_what_root_installs_for_everybody_can_be_opened_by_everybody(self):
        for user, mode in {"0": 0o755, "1000": 0o700}.items():
            with self.subTest(user):
                self.stub("bin/id", f"echo {user}")
                home = os.path.dirname(self.write(f"home{user}/.keep", ""))
                folder = os.path.join(self.home, f"for {user}", "bin")
                args = {"home": home, "binary": f"{folder}/zingela", "umask": 0o077}
                self.install("--prefix", folder, **args)
                for path in (folder, os.path.dirname(folder)):
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode, path)

    def test_a_zingela_that_works_stays_when_the_new_one_is_of_no_use(self):
        self.install()
        for reason, (program, script) in WAYS_TO_FAIL.items():
            with self.subTest(reason):
                replaced = os.path.join(self.bin, program)
                os.rename(replaced, os.path.join(self.home, program))
                self.stub(f"bin/{program}", script)
                ran = self.pipe("install.sh")
                os.rename(os.path.join(self.home, program), replaced)
                self.assertNotEqual(ran.returncode, 0)
                self.assertIn(reason, ran.stderr)
                self.assertEqual(self.names_in(".local/bin"), ["zingela"])
                self.assertEqual(self.read(INSTALLED)[-1], "echo zingela 0.0.0")

    def test_it_says_who_finds_zingela_after_sudo(self):
        self.stub("bin/id", OWNER)
        for number, (env, folder, hint) in enumerate(HINTS_AFTER_SUDO):
            with self.subTest(env, folder = folder):
                home = os.path.dirname(self.write(f"home{number}/.keep", ""))
                folder = os.path.normpath(f"{home}/{folder}")
                args, binary = ["--prefix", folder], f"{folder}/zingela"
                shown = self.install(*args, home = home, binary = binary, **env).stderr
                line = f'export PATH="{folder}:$PATH"'
                expected = f"  zingela is ready.\n\n  ! {hint}\n\n      {line}\n"
                self.assertIn(expected, shown)

    def test_after_su_it_says_whose_it_is_as_after_sudo(self):
        self.stub("bin/id", OWNER.replace("1000", "0"))
        for name, is_somebody_else in {"newcomer": True, "owner": False, "": False}.items():
            with self.subTest(name):
                shown = self.install(USER = name).stderr
                self.assertEqual(PRIVATE.format("su") in shown, is_somebody_else, shown)

    def test_after_sudo_it_names_an_older_zingela(self):
        self.stub("bin/zingela", "echo another zingela")
        args = {"binary": "tools/zingela", "SUDO_USER": "newcomer"}
        shown = self.install("--prefix", "tools", **args).stderr
        self.assertIn(f"zingela or still runs {self.bin}/zingela, run:\n", shown)

    def test_after_sudo_it_names_a_copy_that_the_caller_keeps_at_home(self):
        self.stub("bin/getent", GETENT)
        for case, is_named in COPIES_OF_THE_CALLER.items():
            caller, user, folder, copy = case.split()
            with self.subTest(case):
                self.stub("bin/id", OWNER.replace("1000", user))
                self.write("home/.keep", "")
                self.stub(f"newcomer/{copy}/zingela", "echo an older zingela")
                folder = f"{self.home}/{folder}"
                args = {"home": "home", "binary": f"{folder}/zingela"}
                args |= dict([caller.split("=")])
                shown = self.install("--prefix", folder, **args).stderr
                shutil.rmtree(f"{self.home}/newcomer")
                hint = (
                    "  zingela is ready.\n\n  ! if your terminal still runs "
                    f"{self.home}/newcomer/{copy}/zingela, delete that file\n"
                )
                self.assertEqual(hint in shown, is_named, shown)
                self.assertEqual("delete that file\n" in shown, is_named)

    def test_root_keeps_a_folder_that_others_can_change_off_its_own_path(self):
        self.stub("bin/id", ROOT)
        self.write("home/.keep", "")
        folder = f"{self.home}/tools"
        line = f'export PATH="{folder}:$PATH"'
        args = {"home": "home", "binary": f"{folder}/zingela"}
        shown = self.install("--prefix", folder, **args).stderr
        if os.stat("/").st_uid == os.geteuid():
            self.assertIn(line, self.read("home/.bashrc"))
            return
        self.assertIn(
            "this terminal does not find zingela yet; "
            f"add {folder} to the PATH of whoever uses it, or run:\n\n      {line}\n",
            shown
        )
        self.assertEqual(self.names_in("home"), [".cache", ".keep"])

        nobody_can = "others_can_change() { return 1; }\nwire_path"
        args = (nobody_can, "--prefix", "/opt/tools")
        self.run_instead_of_main("install.sh", *args, home = "home")
        self.assertIn('export PATH="/opt/tools:$PATH"', self.read("home/.bashrc"))

    def test_the_path_goes_into_a_file_of_the_terminal_and_one_of_the_login(self):
        for number, (existing, written) in enumerate(FILES_FOR.items()):
            with self.subTest(existing):
                home = f"home{number}"
                self.write(f"{home}/.keep", "")
                for name in existing.split():
                    self.write(f"{home}/{name}", "export SETTING=kept\n")
                before = set(os.listdir(os.path.join(self.home, home)))
                self.install(home = home)
                self.install(home = home)
                after = set(os.listdir(os.path.join(self.home, home)))
                created = after - before - {".cache", ".local"}
                self.assertEqual(created, written - before)
                line = f'export PATH="{self.home}/{home}/.local/bin:$PATH"'
                for name in {*existing.split(), *written}:
                    count = self.read(f"{home}/{name}").count(line)
                    self.assertEqual(count, int(name in written), name)

    def test_a_login_file_that_reads_bashrc_stays_as_it_is(self):
        reads_bashrc = "[ -f ~/.bashrc ] && . ~/.bashrc"
        self.write(".bash_profile", f"{reads_bashrc}\n")
        self.install()
        self.assertEqual(self.read(".bash_profile"), [reads_bashrc])
        self.assertIn(
            f'export PATH="{self.home}/.local/bin:$PATH"',
            self.read(".bashrc")
        )

    def test_a_login_shell_keeps_its_settings_and_finds_the_binary(self):
        self.write(".profile", "export SETTING=kept\n")
        self.install()
        login = ["bash", "-l", "-c", 'echo "$SETTING"; command -v zingela']
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        shown = subprocess.run(login, env = env, stdout = subprocess.PIPE, check = True)
        expected = f"kept\n{self.home}/{INSTALLED}\n"
        self.assertTrue(shown.stdout.decode().endswith(expected), shown.stdout)

    def test_zsh_and_fish_get_the_path_in_the_folder_that_they_read(self):
        self.write("zsh/.zshrc", "")
        self.install(SHELL = "/usr/bin/zsh", ZDOTDIR = f"{self.home}/zsh")
        line = f'export PATH="{self.home}/.local/bin:$PATH"'
        self.assertIn(line, self.read("zsh/.zshrc"))
        self.install(SHELL = "/usr/bin/fish", XDG_CONFIG_HOME = f"{self.home}/settings")
        line = FISH_LINE.format(f"{self.home}/.local/bin")
        self.assertEqual(self.read("settings/fish/conf.d/zingela.fish"), [line])

    def test_zsh_is_asked_for_a_folder_that_it_does_not_export(self):
        self.stub("bin/zsh", ZSH)
        os.mkdir(f"{self.home}/settings of zsh")
        self.install(SHELL = "/usr/bin/zsh")
        line = f'export PATH="{self.home}/.local/bin:$PATH"'
        self.assertIn(line, self.read("settings of zsh/.zshrc"))
        named = f"{self.home}/settings of zsh/.zshrc:{line}"
        self.assertIn(named, self.uninstall().stderr)

    def test_a_file_that_cannot_be_written_is_named_with_its_line(self):
        for shell, (files, next_step) in UNWRITABLE_FILES.items():
            with self.subTest(shell):
                home = f"{self.home}/{shell}"
                for name in files.split():
                    os.makedirs(f"{home}/{name}")
                shown = self.install(home = shell, SHELL = f"/bin/{shell}").stderr
                advice = f'to it yourself:  export PATH="{home}/.local/bin:$PATH"'
                for name in files.split():
                    refused = f"cannot write to {home}/{name}. Add this line"
                    self.assertIn(f"{refused} {advice}", shown)
                self.assertIn(f"yet; {next_step}, or run:", shown)

    def test_a_folder_of_fish_that_cannot_be_written_does_not_stop_it(self):
        self.write(".config", "")
        shown = self.install(SHELL = "/usr/bin/fish").stderr
        refused = f"cannot write to {self.home}/{FISH_FILE}. Add this line"
        line = FISH_LINE.format(f"{self.home}/.local/bin")
        self.assertIn(f"{refused} to it yourself:  {line}\n", shown)
        self.assertIn("yet; add that line and open a new one, or run:", shown)

    def test_the_settings_of_other_shells_are_left_to_their_user(self):
        shown = self.install(SHELL = "/usr/bin/tcsh").stderr
        self.assertIn(
            f"  ! add {self.home}/.local/bin to the front of the PATH "
            "in the settings of tcsh yourself\n",
            shown
        )
        self.assertNotIn("export PATH=", shown)
        self.assertEqual(self.names_in("."), [".cache", ".local", "bin"])

    def test_it_says_which_zingela_a_terminal_runs(self):
        self.stub("bin/zingela", "echo another zingela")
        shown = self.install().stderr
        self.assertIn(
            f"still runs {self.bin}/zingela; open a new one, "
            "and delete that file if it runs there too, or run:\n",
            shown
        )
        self.assertNotIn("existing install", shown)
        path = f"{self.bin}:{self.home}/.local/bin"
        shown = self.install(PATH = path).stderr
        self.assertIn(f"existing install at {self.home}/{INSTALLED}, updating", shown)
        self.assertIn(f"{self.bin}/zingela comes first on your PATH", shown)
        self.assertNotIn("export PATH=", shown)

    def test_a_prefix_may_be_relative_or_start_with_the_home_directory(self):
        for args in (["--prefix", "tools"], ["--prefix=tools"], ["--prefix=~/tools"]):
            with self.subTest(args):
                self.install(*args, binary = "tools/zingela")
                line = f'export PATH="{self.home}/tools:$PATH"'
                self.assertIn(line, self.read(".profile"))
                self.assertIn(line, self.uninstall(*args).stderr)
                self.assertEqual(self.names_in("tools"), [])

    def test_a_prefix_may_be_the_home_directory_itself(self):
        for arg in ("--prefix=~", "--prefix=~/"):
            with self.subTest(arg):
                self.install(arg, binary = "zingela")
                self.assertIn(f'export PATH="{self.home}:$PATH"', self.read(".profile"))
                self.uninstall(arg)
                self.assertNotIn("zingela", self.names_in("."))

    def test_a_slash_at_the_end_of_a_prefix_adds_no_second_line(self):
        for prefix in ("tools", "tools/"):
            self.install("--prefix", prefix, binary = "tools/zingela")
        line = f'export PATH="{self.home}/tools:$PATH"'
        self.assertEqual(self.read(".bashrc"), ["", line])

    def test_a_prefix_that_is_of_no_use_is_named(self):
        self.write("file", "")
        self.write("tools/zingela/mine.txt", "mine")
        for prefix, problem in USELESS_PREFIXES.items():
            with self.subTest(prefix):
                ran = self.pipe("install.sh", "--prefix", prefix)
                self.assertEqual(ran.returncode, 1)
                expected = problem.format(f"{self.home}/{prefix}")
                self.assertIn(f"{expected}; choose another directory", ran.stderr)
        self.assertEqual(self.names_in("tools/zingela"), ["mine.txt"])
        self.assertNotIn(".cache", self.names_in("."))

    def test_a_link_that_leads_nowhere_is_named_before_anything_is_built(self):
        link = f"{self.home}/nowhere"
        os.symlink("gone", link)
        for home in (".", "home"):
            with self.subTest(home):
                os.makedirs(f"{self.home}/{home}", exist_ok = True)
                ran = self.pipe("install.sh", "--prefix", link, home = home)
                self.assertEqual(ran.returncode, 1)
                self.assertIn(f"x cannot write to {link}; choose another", ran.stderr)
                self.assertNotIn(".cache", self.names_in(home))

    def test_a_folder_that_is_on_the_path_is_not_added(self):
        shown = self.install(PATH = f"{self.bin}:{self.home}/.local/bin").stderr
        self.assertIn(f"{self.home}/.local/bin already on PATH", shown)
        self.assertNotIn("still runs", shown)
        self.assertNotIn(".bashrc", self.names_in("."))

    def test_a_prefix_without_a_directory_is_refused(self):
        for script in ("install.sh", "uninstall.sh"):
            for arg in ("--prefix", "--prefix="):
                with self.subTest(script, arg = arg):
                    ran = self.pipe(script, arg)
                    self.assertEqual(ran.returncode, 1)
                    self.assertIn("--prefix needs a directory", ran.stderr)


class Removal(Sandbox):
    """
    The uninstaller takes away what the installer made and names what stays
    """
    def test_the_binary_and_its_folders_in_the_cache_go(self):
        self.install()
        self.write(f"{INSTALLED}.part", "")
        for folder in "other zingela-build.1a2b3c zingela-src.part zingela-zig".split():
            self.write(f".cache/{folder}/.keep", "")
        self.assertIn("zingela removed.", self.uninstall().stderr)
        self.assertEqual(self.names_in(".local/bin"), [])
        self.assertEqual(self.names_in(".cache"), ["other", "zig"])

    def test_a_folder_that_only_root_can_remove_is_named_with_the_command(self):
        self.install()
        self.stub("bin/rm", RM_THAT_KEEPS_FOLDERS)
        shown = self.uninstall().stderr
        self.assertIn(f"As root, run:  rm -rf {self.home}/{CLONE}\n", shown)
        self.assertNotIn("Permission denied", shown)
        self.assertNotIn("removed cache", shown)
        self.assertIn("is still on your PATH", shown)
        self.assertIn("zingela removed.", shown)

    @needs_folders_of_somebody_else
    def test_after_sudo_it_looks_in_the_folders_that_the_installer_uses(self):
        self.install(SHELL = "/usr/bin/fish")
        line = f'export PATH="{self.home}/.local/bin:$PATH"'
        self.write(".zshrc", f"{line}\n")
        names = ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR")
        kept = dict.fromkeys(names, f"{OF_SOMEBODY_ELSE}/new")
        for caller, user in {"SUDO_USER": 1000, "DOAS_USER": 1000, "USER": 0}.items():
            with self.subTest(caller):
                self.stub("bin/id", f"echo {user}")
                self.write(f"{CLONE}/.keep", "")
                self.write(INSTALLED, "")
                shown = self.uninstall(**{caller: "newcomer"}, **kept).stderr
                self.assertEqual(self.names_in(".cache"), ["zig"])
                self.assertIn(f"{self.home}/{FISH_FILE}:", shown)
                self.assertIn(f"{self.home}/.zshrc:{line}", shown)

    def test_a_clone_that_the_installer_kept_stays(self):
        kept = os.path.dirname(self.write(f"{CLONE}.20260704-120000/mine.txt", "mine"))
        self.assertIn(f"kept {kept}, which may hold", self.uninstall().stderr)
        self.assertEqual(self.names_in(kept), ["mine.txt"])

    def test_it_names_a_zingela_in_another_folder(self):
        for name in ("tools", "my tools"):
            self.install("--prefix", name, binary = f"{name}/zingela")
        path = f"{self.bin}:{self.home}/tools:{self.home}/my tools"
        ran = self.pipe("uninstall.sh", PATH = path)
        self.assertEqual(ran.returncode, 1)
        self.assertIn(
            f"x zingela is in {self.home}/tools; to remove it, "
            f"run this again with --prefix {self.home}/tools\n",
            ran.stderr
        )
        self.assertNotIn("removed", ran.stderr)
        self.assertIn("zingela-src", self.names_in(".cache"))
        shown = self.uninstall("--prefix", "tools", PATH = path).stderr
        self.assertNotIn("zingela-src", self.names_in(".cache"))
        self.assertIn(f"still runs {self.home}/my tools/zingela; to remove", shown)
        self.assertIn(f"again with --prefix {self.home}/my\\ tools\n", shown)
        self.assertIn("zingela removed.", shown)

    def test_without_a_zingela_it_does_not_say_that_it_removed_one(self):
        self.write(f"{INSTALLED}/mine.txt", "mine")
        shown = self.uninstall().stderr
        self.assertEqual(self.names_in(INSTALLED), ["mine.txt"])
        self.assertIn("there is no zingela to remove; if you put it into", shown)
        self.assertNotIn("zingela removed.", shown)

    def test_somebody_who_used_sudo_learns_why_nothing_was_removed(self):
        self.stub("bin/id", "echo owner")
        for variable, tool in {"SUDO_USER": "sudo", "DOAS_USER": "doas"}.items():
            with self.subTest(tool):
                ran = self.pipe("uninstall.sh", **{variable: "newcomer"})
                self.assertEqual(ran.returncode, 1)
                self.assertIn(
                    "owner has no zingela there; to remove the one of newcomer, "
                    f"run this again without {tool}\n",
                    ran.stderr
                )

    def test_a_binary_that_it_cannot_remove_is_named(self):
        self.install()
        self.stub("bin/rm", "exit 1")
        ran = self.pipe("uninstall.sh")
        self.assertEqual(ran.returncode, 1)
        self.assertIn(f"cannot remove {self.home}/{INSTALLED}; run this", ran.stderr)

    def test_it_names_the_files_that_put_the_folder_on_the_path(self):
        self.write(".zshrc", "export SETTING=kept\n")
        self.install()
        shown = self.uninstall().stderr
        line = f'export PATH="{self.home}/.local/bin:$PATH"'
        self.assertIn(f"{self.home}/.bashrc:{line}", shown)
        self.assertIn(f"{self.home}/.profile:{line}", shown)
        self.assertNotIn(".zshrc", shown)

    def test_it_names_the_file_for_fish(self):
        env = {"SHELL": "/usr/bin/fish", "XDG_CONFIG_HOME": f"{self.home}/settings"}
        self.install(**env)
        shown = self.uninstall(**env).stderr
        file = f"{self.home}/settings/fish/conf.d/zingela.fish"
        line = FISH_LINE.format(f"{self.home}/.local/bin")
        self.assertIn(f"{file}:{line}", shown)

    def test_it_names_a_line_with_or_without_quotes_and_a_slash(self):
        for form, file in PATH_LINES.items():
            for folder in ("tools", "tools/"):
                line = form.format(f"{self.home}/{folder}")
                self.write(file, f"{line}\n")
                for prefix in ("tools", "tools/"):
                    with self.subTest(line, prefix = prefix):
                        shown = self.uninstall("--prefix", prefix).stderr
                        self.assertIn(f"{self.home}/{file}:{line}", shown)
                        remembered = line.startswith("fish_add_path")
                        self.assertEqual("fish_user_paths" in shown, remembered)

    def test_it_says_nothing_about_a_path_that_it_does_not_find(self):
        self.install()
        for name in (".bashrc", ".profile"):
            self.write(name, "")
        self.assertNotIn("PATH", self.uninstall().stderr)

    def test_an_unknown_option_removes_nothing(self):
        self.install()
        ran = self.pipe("uninstall.sh", "--prefx=tools")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("unknown option: --prefx=tools", ran.stderr)
        self.assertEqual(self.names_in(".local/bin"), ["zingela"])
