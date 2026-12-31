#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Zero-friction install script. Anyone who clones this project should
# be able to run `./install.sh` and end up with a working setup,
# regardless of whether they have uv or just installed yet.
#
# What this script does, in order:
#   1. Checks that curl, tar and gzip are installed, if there is something
#      to download and unpack
#   2. Installs uv if it is missing (uv is the Python package manager we use)
#   3. Installs just if it is missing, or too old to read our justfile
#      (just is the command runner)
#   4. Calls `just setup` to create the venv and install dependencies
#   5. Calls `just test` to prove that the tool works on this machine
#   6. Makes sure your terminal can find uv and just
#   7. Prints next steps
#
# It does not check your Python version, because it does not matter. uv
# looks for a Python that satisfies `requires-python` in pyproject.toml,
# and downloads one if this machine has none.
#
# Run with:  ./install.sh
# Or:        bash install.sh

# -----------------------------------------------------------------------------
# Bash safety flags — fail fast and loud
# -----------------------------------------------------------------------------
# -e : exit immediately if any command returns a non-zero (error) status
# -u : treat unset variables as an error
# -o pipefail : if any command in a pipeline fails, the whole pipeline fails
set -euo pipefail

# -----------------------------------------------------------------------------
# Color helpers — pretty terminal output without external dependencies
# -----------------------------------------------------------------------------
# These are ANSI escape codes. \033 is the ESC character; the bracketed
# digits tell the terminal which color to switch to. NC = "no color",
# resets back to whatever the terminal had before.
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

# Tiny helper functions so we don't repeat the format strings everywhere.
# `>&2` redirects to stderr (where errors belong) instead of stdout.
info()    { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
error()   { echo -e "${RED}[ERROR]${NC} $1" >&2; }
success() { echo -e "${GREEN}[OK]${NC} $1"; }

# -----------------------------------------------------------------------------
# HOME — the folder that belongs to you
# -----------------------------------------------------------------------------
# Every terminal sets HOME. A script that a computer starts by itself, such
# as a cloud server that sets itself up, can run without it, and then
# `set -u` would stop us at the first $HOME below. bash knows the answer
# anyway: when HOME is not set, it looks up which folder is yours and puts
# that in the place of `~`.
if [ -z "${HOME:-}" ]; then
    unset HOME
    export HOME=~
fi

# -----------------------------------------------------------------------------
# PATH — the list of folders a shell searches when you type a command
# -----------------------------------------------------------------------------
# uv and just both get installed into this one folder.
INSTALL_DIR="$HOME/.local/bin"

# Remember the list YOUR terminal uses. At the end it tells us whether
# you will be able to run what we installed. Then add our folder to the
# copy this script uses, so it finds uv and just right away.
STARTING_PATH="$PATH"
export PATH="$PATH:$INSTALL_DIR"

# -----------------------------------------------------------------------------
# Options — the words after ./install.sh on the command line
# -----------------------------------------------------------------------------
# `$#` is how many there are, and `$1` is the first. This script knows one
# option. Anything else is most likely a typo, and a typo should not install
# things on your machine, so we stop.
read_options() {
    if [ $# -eq 0 ]; then
        return 0
    fi

    case "$1" in
        -h|--help)
            echo "Usage: ./install.sh"
            echo ""
            echo "Installs uv and just into $INSTALL_DIR if they are missing,"
            echo "and just also if yours is too old for this project. Then it"
            echo "sets up the project, runs its tests, and makes sure your"
            echo "terminal finds both. It needs no sudo."
            exit 0 ;;
        *)
            error "Unknown option: $1 (try --help)"
            exit 1 ;;
    esac
}

# -----------------------------------------------------------------------------
# Temporary files — in your home folder instead of /tmp
# -----------------------------------------------------------------------------
# A program that needs a folder for a moment takes the one that TMPDIR
# names, or else /tmp. The tests in step 5 start little programs from it,
# and some computers forbid that in /tmp.
make_temporary_folder() {
    mkdir -p "$HOME/.cache"
    # `mktemp -d` makes a new folder and replaces the X's with random letters.
    TMPDIR="$(mktemp -d "$HOME/.cache/install.XXXXXX")"
    export TMPDIR
    # `trap ... EXIT` runs a command when this script ends, for whatever
    # reason. So the folder never stays behind.
    trap 'rm -rf "$TMPDIR"' EXIT
}

# -----------------------------------------------------------------------------
# Is there a uv that works?
# -----------------------------------------------------------------------------
# Finding a uv on your PATH is not enough. Some people use a program that
# keeps several versions of their tools, such as asdf or mise. It puts a
# stand-in named uv on the PATH, and that one only works after you have
# picked a version. So we ask uv for its version number, and all we look at
# is whether it answers. `&>/dev/null` throws the answer itself away.
uv_works() {
    uv --version &>/dev/null
}

# -----------------------------------------------------------------------------
# Is there a just that understands our justfile?
# -----------------------------------------------------------------------------
# `just --list` reads the justfile in this folder and prints its recipes.
# Ours sorts them into groups with `[group(...)]`, which an older just does
# not know. The just 1.21 that Ubuntu 24.04 hands out stops there with
# "Unknown attribute". So this one command answers two questions: is there
# a just, and can it read our recipes?
just_reads_our_recipes() {
    just --list &>/dev/null
}

# -----------------------------------------------------------------------------
# Step 1 — Confirm that we can download and unpack
# -----------------------------------------------------------------------------
check_tools() {
    # Nothing to download? Then it does not matter.
    if uv_works && just_reads_our_recipes; then
        return 0
    fi

    # curl downloads uv and just. Each of them arrives packed into one file,
    # which tar and gzip unpack. Almost every computer has all three, but a
    # small cloud server may not.
    # `command -v <name>` prints the path of <name> if it exists, nothing
    # otherwise. `&>/dev/null` discards both stdout and stderr — we only
    # care about the exit code (0 = found, non-zero = missing).
    local tool
    for tool in curl tar gzip; do
        if ! command -v "$tool" &>/dev/null; then
            error "This script needs $tool to install uv and just, and $tool is not here. To get it:"
            error "  Debian/Ubuntu:  sudo apt update && sudo apt install $tool"
            error "  Fedora/Rocky:   sudo dnf install $tool"
            exit 1
        fi
    done
}

# -----------------------------------------------------------------------------
# Step 2 — Install uv if missing (https://docs.astral.sh/uv)
# -----------------------------------------------------------------------------
install_uv() {
    # Already installed? Print confirmation and bail out of this function.
    # `return 0` exits the function with success — the caller continues.
    if uv_works; then
        success "uv already installed ($(uv --version))"
        return 0
    fi

    info "Installing uv (Python package manager)..."
    # A shell takes the first match it finds, going through the folders of
    # PATH from the front. Ours goes to the front now, so that the new uv is
    # found before one that does not work.
    export PATH="$INSTALL_DIR:$PATH"
    # Pipe the official install script into sh. `-LsSf`:
    #   -L : follow redirects
    #   -s : silent (no progress meter)
    #   -S : show errors even when silent
    #   -f : fail on HTTP errors instead of writing them to disk
    # UV_INSTALL_DIR controls where the binary lands.
    #
    # The last thing that script does is leave a note for itself in
    # ~/.config. Where it is not allowed to write there, it reports a
    # failure although uv is already in place. So when it fails we ask the
    # question that matters: does uv run now?
    if ! curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR="$INSTALL_DIR" sh; then
        if ! uv_works; then
            error "uv could not be installed. The lines above say what went wrong."
            exit 1
        fi
        warn "The installer of uv reported a problem, but uv is in place and runs."
    fi
    success "uv installed"
}

# -----------------------------------------------------------------------------
# Step 3 — Install just if missing (https://github.com/casey/just)
# -----------------------------------------------------------------------------
install_just() {
    if just_reads_our_recipes; then
        success "just already installed ($(just --version))"
        return 0
    fi

    # A just that cannot read our recipes but knows its own version number
    # is an old one.
    if just --version &>/dev/null; then
        warn "Your $(just --version) is too old to read this project's justfile."
    fi

    info "Installing just (command runner)..."
    # Make sure the install destination exists first.
    mkdir -p "$INSTALL_DIR"
    # Official install script. `--to <dir>` controls where the binary lands.
    # `--proto '=https'` rejects any protocol but HTTPS.
    # `--tlsv1.2` insists on a modern TLS version.
    # `--tag` names the version. Without it the script asks GitHub for the
    # newest one, and GitHub stops answering after 60 questions an hour
    # from one network.
    # `--force` allows the script to replace an old just in our folder.
    curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh \
        | bash -s -- --to "$INSTALL_DIR" --tag 1.60.0 --force
    # Our folder goes to the front here too, so that the new just is found
    # before an old one somewhere else.
    export PATH="$INSTALL_DIR:$PATH"
    success "just installed"
}

# -----------------------------------------------------------------------------
# Step 4 — Use just to set up the project (venv + dependencies)
# -----------------------------------------------------------------------------
project_setup() {
    info "Running 'just setup'..."
    # Calling our own justfile recipe — single source of truth for setup.
    just setup
}

# -----------------------------------------------------------------------------
# Step 5 — Run the tests, to prove that the tool works on this machine
# -----------------------------------------------------------------------------
check_project() {
    info "Running 'just test'..."
    if just test; then
        return 0
    fi

    # Repairing the project takes uv and just, so make sure that your
    # terminal can find them (step 6) before we give up.
    wire_path
    error "uv and just are installed, but some of the project's tests failed."
    error "See \"Tests fail right after install\" in learn/00-OVERVIEW.md."
    exit 1
}

# -----------------------------------------------------------------------------
# Step 6 — Make sure your terminal can find uv and just
# -----------------------------------------------------------------------------
wire_path() {
    # Look for a uv that works, and for a just that reads our recipes, with
    # the PATH your terminal started us with. The parentheses run this in a
    # copy of the shell, so changing PATH in there changes nothing out here.
    if (PATH="$STARTING_PATH"; uv_works && just_reads_our_recipes); then
        return 0
    fi

    # Every new terminal runs a startup file, and which one depends on
    # your shell. The line we add to it is in single quotes on purpose:
    # $HOME and $PATH have to be filled in by that terminal, not by us.
    # `local` keeps these variables inside this function instead of
    # leaking them into the rest of the script, and `-a` makes a list.
    # shellcheck disable=SC2016
    local path_line='export PATH="$HOME/.local/bin:$PATH"'
    local next_step="Open a new one"
    local -a startup_files
    local startup_file login_file
    # `${ZDOTDIR:-$HOME}` is the folder in ZDOTDIR, or your home folder when
    # that is not set. It is how zsh lets you keep its files elsewhere.
    # XDG_CONFIG_HOME does the same for fish.
    case "$(basename "${SHELL:-bash}")" in
        zsh)  startup_files=("${ZDOTDIR:-$HOME}/.zshrc") ;;
        fish) startup_files=("${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish") ;;
        bash) startup_files=("$HOME/.bashrc")
              # A new Mac terminal skips .bashrc, and so does a login, over
              # ssh for example. Both read the first of these three files
              # that exists. On most systems that one goes on to read
              # .bashrc. If it does not, it needs the line as well.
              for login_file in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                  if [ -f "$login_file" ]; then
                      break
                  fi
              done
              if ! grep -qs '^[^#]*bashrc' "$login_file"; then
                  startup_files+=("$login_file")
              fi ;;
        *)    # What the other shells read in a new terminal differs. All of
              # them read this file when you log in.
              startup_files=("$HOME/.profile")
              next_step="Log in again" ;;
    esac

    # A script cannot change the terminal it was started from, so the
    # terminal that is open right now needs a little help.
    local advice="This terminal does not begin its search in ~/.local/bin yet. $next_step, or run this first:"

    for startup_file in "${startup_files[@]}"; do
        # Add the line once. `-x` matches whole lines and `-F` takes the
        # text literally, so a comment that mentions the folder does not
        # count.
        if grep -qxF "$path_line" "$startup_file" 2>/dev/null; then
            continue
        fi

        # Writing fails when the file belongs to root, for example. A
        # command that fails as the condition of an `if` does not stop the
        # script, so we get to explain what to do instead.
        if { mkdir -p "$(dirname "$startup_file")" &&
             printf '\n%s\n' "$path_line" >> "$startup_file"; } 2>/dev/null; then
            success "Added $INSTALL_DIR to your PATH in $startup_file"
        else
            advice="Could not write to $startup_file. Add this line to it yourself, or run it in every terminal:"
        fi
    done

    warn "$advice"
    echo ""
    echo "  $path_line"
    echo ""
}

# -----------------------------------------------------------------------------
# Main — orchestrate the steps and print next instructions
# -----------------------------------------------------------------------------
main() {
    read_options "$@"

    # The justfile is next to this script, and just looks for it in the
    # folder you are in. `${BASH_SOURCE[0]}` is the path of this script,
    # and `dirname` cuts the file name off it. So this takes us to the
    # project, wherever you started the script from. `$PWD` is the folder
    # you are in, and we remember it for the last step.
    local starting_folder="$PWD"
    cd "$(dirname "${BASH_SOURCE[0]}")"

    echo ""
    echo "================================================"
    echo "  hash-identifier — install"
    echo "================================================"
    echo ""

    check_tools
    make_temporary_folder
    install_uv
    install_just
    project_setup
    check_project

    echo ""
    echo "================================================"
    success "Install complete!"
    echo "================================================"
    echo ""
    wire_path
    echo "Next steps:"
    # The commands below work in the project folder. `%q` writes the path
    # so that you can paste it, with a space in it for example.
    if [ "$PWD" != "$starting_folder" ]; then
        echo "  cd $(printf '%q' "$PWD")"
    fi
    # Each command has a line of its own. In zsh, the shell of every Mac, a #
    # behind it would start no comment. It would be one more argument.
    echo "  Identify a hash:"
    echo "    just run -- 5f4dcc3b5aa765d61d8327deb882cf99"
    echo "  See the options:"
    echo "    just run -- --help"
    echo "  Run the test suite:"
    echo "    just test"
    echo ""
}

# `"$@"` forwards every argument the script was called with into main,
# which hands them to read_options.
main "$@"
