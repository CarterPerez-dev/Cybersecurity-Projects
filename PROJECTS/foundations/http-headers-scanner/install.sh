#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Zero-friction install script. Anyone who clones this project should
# be able to run `./install.sh` and end up with a working setup,
# regardless of whether they have uv or just installed yet.
#
# What this script does, in order:
#   1. Installs uv if it is missing (uv is the Python package manager we use)
#   2. Installs just if it is missing (just is the command runner)
#   3. Calls `just setup` to create the venv and install dependencies
#   4. Prints next steps
#
# There is no check for Python here. uv looks for a version that fits
# `requires-python` in pyproject.toml and downloads one if there is none,
# so it does not matter which Python this computer has.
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
# Step 1 — Install uv if missing (https://docs.astral.sh/uv)
# -----------------------------------------------------------------------------
install_uv() {
    # `command -v <name>` prints the path of <name> if it exists, nothing
    # otherwise. `&>/dev/null` discards both stdout and stderr — we only
    # care about the exit code (0 = found, non-zero = missing).
    # Already installed? Print confirmation and bail out of this function.
    # `return 0` exits the function with success — the caller continues.
    if command -v uv &>/dev/null; then
        success "uv already installed ($(uv --version))"
        return 0
    fi

    info "Installing uv (Python package manager)..."
    # Pipe the official install script into sh. `-LsSf`:
    #   -L : follow redirects
    #   -s : silent (no progress meter)
    #   -S : show errors even when silent
    #   -f : fail on HTTP errors instead of writing them to disk
    curl -LsSf https://astral.sh/uv/install.sh | sh

    # The installer drops uv into ~/.local/bin or ~/.cargo/bin.
    # Add both to PATH for the rest of THIS script's run.
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

    # If we still cannot find uv, something went wrong.
    if ! command -v uv &>/dev/null; then
        error "uv install completed but \`uv\` is still not on PATH."
        error "Restart your shell and re-run this script, or add uv to PATH manually."
        exit 1
    fi
    success "uv installed"
}

# -----------------------------------------------------------------------------
# Step 2 — Install just if missing (https://github.com/casey/just)
# -----------------------------------------------------------------------------
install_just() {
    if command -v just &>/dev/null; then
        success "just already installed ($(just --version))"
        return 0
    fi

    info "Installing just (command runner)..."
    # Make sure the install destination exists first.
    mkdir -p "$HOME/.local/bin"
    # Official install script. `--to <dir>` controls where the binary lands.
    # `--proto '=https'` rejects any protocol but HTTPS.
    # `--tlsv1.2` insists on a modern TLS version.
    curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh \
        | bash -s -- --to "$HOME/.local/bin"

    export PATH="$HOME/.local/bin:$PATH"
    success "just installed"
}

# -----------------------------------------------------------------------------
# Step 3 — Use just to set up the project (venv + dependencies)
# -----------------------------------------------------------------------------
project_setup() {
    info "Running 'just setup'..."
    # Calling our own justfile recipe — single source of truth for setup.
    just setup
}

# -----------------------------------------------------------------------------
# Main — orchestrate the steps and print next instructions
# -----------------------------------------------------------------------------
main() {
    echo ""
    echo "================================================"
    echo "  http-headers-scanner — install"
    echo "================================================"
    echo ""

    install_uv
    install_just
    project_setup

    echo ""
    echo "================================================"
    success "Install complete!"
    echo "================================================"
    echo ""
    echo "Next steps:"
    echo "  just run -- https://example.com   # scan a real URL"
    echo "  just run -- --help                # see options"
    echo "  just test                         # run the test suite"
    echo ""
}

# `"$@"` forwards every argument the script was called with into main.
# We do not use any args today, but keeping this pattern means future
# flags can be added without changing the bottom of the file.
main "$@"
