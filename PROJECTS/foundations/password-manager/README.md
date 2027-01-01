```json
 ____    ______  ____    ____        __  __  ______  __  __  __     ______
/\  _`\ /\  _  \/\  _`\ /\  _`\     /\ \/\ \/\  _  \/\ \/\ \/\ \   /\__  _\
\ \ \L\ \ \ \L\ \ \,\L\_\ \,\L\_\   \ \ \ \ \ \ \L\ \ \ \ \ \ \ \  \/_/\ \/
 \ \ ,__/\ \  __ \/_\__ \\/_\__ \    \ \ \ \ \ \  __ \ \ \ \ \ \ \  __\ \ \
  \ \ \/  \ \ \/\ \/\ \L\ \/\ \L\ \   \ \ \_/ \ \ \/\ \ \ \_\ \ \ \L\ \\ \ \
   \ \_\   \ \_\ \_\ `\____\ `\____\   \ `\___/\ \_\ \_\ \_____\ \____/ \ \_\
    \/_/    \/_/\/_/\/_____/\/_____/    `\/__/  \/_/\/_/\/_____/\/___/   \/_/
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Foundations-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations/password-manager)
[![Tier: Foundations](https://img.shields.io/badge/Tier-Foundations-00C9A7?style=flat&logo=bookstack&logoColor=white)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations)
[![Difficulty: Hardest Foundation](https://img.shields.io/badge/Difficulty-Hardest_Foundation-FF6B6B?style=flat&logo=target&logoColor=white)](#)
[![Python 3.13](https://img.shields.io/badge/Python-3.13%2B-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![Argon2id](https://img.shields.io/badge/KDF-Argon2id-8E44AD?style=flat&logo=keepassxc&logoColor=white)](https://en.wikipedia.org/wiki/Argon2)
[![AES-256-GCM](https://img.shields.io/badge/Cipher-AES--256--GCM-2E86C1?style=flat&logo=letsencrypt&logoColor=white)](https://en.wikipedia.org/wiki/Galois/Counter_Mode)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?style=flat&logo=pytest&logoColor=white)](https://pytest.org)
[![Lint](https://img.shields.io/badge/lint-ruff%20%2B%20mypy%20%2B%20pylint-D7FF64?style=flat)](https://github.com/astral-sh/ruff)

> Encrypted command-line password manager — Argon2id key derivation, AES-256-GCM authenticated encryption, atomic durable writes, advisory file locking. One master password protects every credential you trust to it.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

> [!NOTE]
> **Foundations tier — the hardest of the three.** This is a stepping stone *into* the beginner tier. It assumes no prior Python experience but ramps faster than [`hash-identifier`](../hash-identifier) and [`http-headers-scanner`](../http-headers-scanner). The source is heavily commented as a teaching aid, the `learn/` folder explains every cryptographic idea from zero, and every Python feature is introduced when it first appears. If "what's a `@dataclass`" feels like the wrong question, start with `hash-identifier` first.

## What It Does

- Stores credentials in a single encrypted JSON file at `~/.password-vault/vault.json` (file mode `0600`, folder mode `0700`)
- Derives a 32-byte AES key from your master password via **Argon2id** (3 passes, 64 MiB, 4 lanes: the second recommended option of [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#name-parameter-choice), above OWASP's minimums). One derivation takes roughly 50 to 200 ms on a recent desktop CPU
- Encrypts vault contents with **AES-256-GCM** — confidentiality + tamper detection in one primitive
- **Atomic, durable** writes: tmp file → fsync → atomic rename → directory fsync. A crash or a full disk never leaves half a vault behind
- **Safe with several terminals**: if another `pv` changed the vault after yours unlocked it, your command saves nothing and tells you to run it again. An advisory `fcntl` lock keeps two saves from running at the same time
- Master password rotation that re-encrypts the entire vault under a fresh salt and key
- Cryptographically secure password generator using `secrets` (never `random`) with a Fisher-Yates shuffle on top of `secrets.randbelow`
- Stores KDF parameters *in the file* — old vaults remain readable when defaults change, and rotation can upgrade them transparently
- Typed exception hierarchy (`WrongPasswordError`, `VaultFormatError`, `EntryNotFoundError`, …) for precise error handling
- Rich-rendered colored panels and tables; pipe-friendly stdout/stderr separation
- Refuses to distinguish "wrong password" from "tampered file" — both look the same cryptographically, exposing the difference helps attackers

## Quick Start

```bash
./install.sh
just run -- init
just run -- add github
just run -- get github
```

If `./install.sh` had to install `uv` or `just`, the terminal you ran it in cannot find them yet. Open a new terminal, or run the `export PATH=...` line the script prints, before the second command.

Nothing appears on the screen while you type a password:

```text
$ pv init
New master password:
Confirm master password:
Vault created at /home/you/.password-vault/vault.json

$ pv add github
Master password:
Username for github: alice
Password for github (hidden):
URL (optional, press Enter to skip): https://github.com
Notes (optional, press Enter to skip):
Added entry: github

$ pv get github
Master password:
╭────────────────── github ──────────────────╮
│ username   alice                           │
│ url        https://github.com              │
│ created    2026-05-13T14:22:10+00:00       │
│ updated    2026-05-13T14:22:10+00:00       │
╰────────────────────────────────────────────╯
Password:
hunter2-but-better
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available recipes.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | What it does |
|---------|--------------|
| `pv init` | Create a new empty vault. Prompts twice for a master password of at least 15 characters. |
| `pv add <name>` | Add an entry. Prompts for username, password, optional URL and notes. `--generate` / `-g` to use a random password, which is shown once the entry is saved. |
| `pv get <name>` | Show every field of one entry. The password is the last line, alone and exactly as stored, so `pv get <name> \| tail -n 1` prints nothing else. |
| `pv list` | Print every entry name as a table (no passwords shown). |
| `pv delete <name>` | Remove an entry by name. |
| `pv gen [length]` | Generate a strong random password and print it to stdout. No vault required. |
| `pv change-password` | Rotate the master password — re-encrypts the entire vault under a fresh salt and key. |

Every command except `gen` takes `--vault PATH` (or `$PV_VAULT`) to point at an alternate vault file. `gen` never opens a vault.

`pv` gives the vault's folder mode `0700` when it creates it. A folder that already exists keeps its permissions, so if yours is open to others, run `chmod 700 ~/.password-vault`.

## Demo: pipe-friendly generation

```bash
# Generate and copy to clipboard (macOS)
just run -- gen 32 | pbcopy

# Generate and copy to clipboard (Linux)
just run -- gen 32 | xclip -selection clipboard

# Generate into a shell variable
PASSWORD=$(just run -- gen 32)

# Letters + digits only, no symbols
just run -- gen 24 --no-symbols
```

> [!IMPORTANT]
> `pv` *never* accepts the master password as a CLI flag. Passwords passed as flags leak into shell history (`history` command) and process listings (`ps aux`). Every prompt uses `getpass.getpass()` — same primitive `sudo` uses — so the password is never echoed and never logged. It reads from the terminal, not from stdin, so a password piped into `pv` is ignored as long as there is a terminal.

## Cryptographic guarantees

| Concern | Mitigation |
|---------|-----------|
| Vault file stolen | Every guess costs a full Argon2id run with 64 MiB of memory, about 50 ms on an Intel i7-14700KF. Guesses run in parallel, though: that one desktop gets through a billion of them in under a year. The strength of your master password decides |
| Vault file tampered | AES-GCM authentication tag refuses to decrypt; same error as "wrong password" by design |
| Power loss mid-save | Atomic write: tmp → fsync → `os.replace` → parent-dir fsync. Always old-or-new, never half |
| Disk full mid-save | The new file replaces the old one only after every byte is written. Otherwise `pv` reports the error and the old vault stays |
| Two `pv` processes overlapping | A save is refused if another `pv` changed the file since it was unlocked. The check and the write share one `fcntl.LOCK_EX` lock on a sidecar `.lock` file (POSIX; on Windows the check runs without the lock) |
| Other users on the same machine | File mode `0600`, so they cannot copy the vault. Folder mode `0700`, so they cannot see its size or when it last changed |
| Vault tmp world-readable | `os.open` with mode `0o600` at the very first syscall — no chmod race window |
| Predictable random output | `secrets` module everywhere — for salts, nonces, passwords, and the Fisher-Yates shuffle |
| Aging KDF parameters | Parameters stored in the vault file; `change-password` can upgrade them transparently |
| Damaged vault file | Salt, nonce, and Argon2 settings are checked before use, with upper limits, so a file cannot ask for terabytes of memory. A clean `VaultFormatError` instead of a crash inside a library |
| Forward-incompatible format | Top-level `version` field; future versions can refuse or migrate |

What this project does *not* defend against — and why — is documented honestly in [`learn/01-CONCEPTS.md §12`](learn/01-CONCEPTS.md#12-putting-it-all-together-the-threat-model).

## Tooling

- `just` lists the available recipes
- `just test` runs pytest (190+ tests: crypto, vault, generator, CLI, install.sh)
- `just test-cov` runs the tests and reports the coverage
- `just lint` runs ruff, mypy, and pylint
- `just format` runs `yang` (needs the internet, because it comes from GitHub)
- `just run -- <cmd> [args]` runs `pv` from this folder

## Requirements

- **Python 3.13+** — if you do not have it, `uv` downloads a copy during the install. An older default `python3` is not a problem.
- [`uv`](https://github.com/astral-sh/uv) — modern Python package manager (auto-installed by `./install.sh`).
- [`just`](https://github.com/casey/just) — command runner (auto-installed by `./install.sh`).
- `curl`, `tar`, and `gzip` — `./install.sh` downloads and unpacks `uv` and `just` with them, and tells you how to install one that is missing.
- Linux, macOS, or WSL2 strongly recommended over native Windows — file locking and directory `fsync` paths are POSIX-flavored. NTFS gives atomic `os.replace` regardless, so native Windows works with reduced concurrency guarantees.

No compilers or system libraries beyond what `argon2-cffi` and `cryptography` install through `uv`. No network access required at runtime.

## Learn

This project includes step-by-step learning materials covering the security theory, architecture, and implementation — written for someone who has never touched Python *or* cryptography before. Read them in order.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Quick start, prerequisites, project layout, common problems |
| [01 - Concepts](learn/01-CONCEPTS.md) | What encryption *is*, KDFs, Argon2id, salts, AES-GCM, nonces, the threat model, real breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Five-file layout, on-disk format, per-command flow diagrams, the atomic-write pipeline |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Line-by-line walkthrough of every source file — every Python feature explained when first encountered |
| [04 - Challenges](learn/04-CHALLENGES.md) | Fifteen extension ideas across four tiers, from a `search` command to porting the vault format to another language |

## See Also

- [`PROJECTS/foundations/hash-identifier`](../hash-identifier) — the easiest foundations project. Start here if password-manager feels too dense.
- [`PROJECTS/foundations/http-headers-scanner`](../http-headers-scanner) — the middle foundations project; covers HTTP and basic I/O.
- [`PROJECTS/beginner/hash-cracker`](../../beginner/hash-cracker) — the natural cracking companion. Once you understand *why* Argon2id is slow, that project shows you what it's slowing *down*.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) — the Argon2 specification, and the source of the parameters in [`constants.py`](src/password_manager/constants.py).
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) — minimum settings for password storage on servers, for comparison.
- [`age`](https://github.com/FiloSottile/age) — a production-quality file encryption tool that makes many of the same trade-offs as this project at a much larger scale.

## License

AGPL 3.0
