```ruby
 ██████╗██████╗ ███████╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
██╔════╝██╔══██╗██╔════╝██╔══██╗██╔════╝████╗  ██║██║   ██║████╗ ████║
██║     ██████╔╝█████╗  ██║  ██║█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
██║     ██╔══██╗██╔══╝  ██║  ██║██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
╚██████╗██║  ██║███████╗██████╔╝███████╗██║ ╚████║╚██████╔╝██║ ╚═╝ ██║
 ╚═════╝╚═╝  ╚═╝╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2321%20intermediate-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/credential-enumeration)
[![Nim](https://img.shields.io/badge/Nim-2.2+-FFE953?style=flat&logo=nim&logoColor=black)](https://nim-lang.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1552-orange?style=flat)](https://attack.mitre.org/techniques/T1552/)

> Post-access credential exposure detection for Linux systems, written in Nim.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Scans Linux home directories for exposed credentials across 7 categories
- Detects unprotected SSH keys, plaintext cloud credentials, browser credential stores, shell history secrets, keyrings, Git tokens, and application credentials
- Classifies findings by severity based on file permissions and exposure risk
- Reports in terminal with color-coded output or structured JSON for automation
- Never prints a full secret, and writes report files that only you can read
- Treats the scanned home as untrusted: file names cannot control your terminal, and special files, huge files and very long lines cannot stall the scan
- Compiles to a single file, which `just release-static` links statically so that it runs without any dependencies

## Quick Start

```bash
bash install.sh
credenum
credenum --dry-run
credenum --format json --output report.json
credenum --target /home/bob --exclude archive
```

The terminal you installed from may not find `credenum` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the second command.

`--dry-run` lists every path the scan would look at. The exit code is 0 when nothing HIGH or CRITICAL was found, 1 when something was, and 2 when the result is incomplete, for example because a directory could not be read. `credenum --help` lists all flags.

On Debian, Ubuntu, Fedora, Arch and openSUSE, `install.sh` needs nothing in advance. On Alpine it needs bash, so run `apk add bash` as root there first. The script installs gcc if there is none, downloads Nim for the build when yours is missing, is too old or fails, and adds `credenum` to your `PATH`. A Nim that it had to download is deleted afterwards, so the `just` recipes need [Nim 2.2 or newer](https://nim-lang.org/install.html) on your machine. The binary is static only if `musl-gcc` is installed. Otherwise it depends on the C library of your system and may not start on an older one. To copy credenum to other machines, build it with `just release-static`.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Stack

**Language:** Nim 2.2+ (ORC memory management)

**Build:** Just, Nimble. Optional: musl (small static binary), UPX (compression), Zig (cross-compilation)

**Testing:** Nim unittest (unit tests, scans of throwaway homes, the built binary), Docker (integration tests with planted credentials)

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
