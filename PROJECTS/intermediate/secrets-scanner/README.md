```regex
██████╗  ██████╗ ██████╗ ████████╗██╗ █████╗
██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██║██╔══██╗
██████╔╝██║   ██║██████╔╝   ██║   ██║███████║
██╔═══╝ ██║   ██║██╔══██╗   ██║   ██║██╔══██║
██║     ╚██████╔╝██║  ██║   ██║   ██║██║  ██║
╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2316%20intermediate-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/secrets-scanner)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![HIBP](https://img.shields.io/badge/HIBP-integrated-2A6DB2?style=flat)](https://haveibeenpwned.com/API/v3)

> Secrets scanner for codebases and git repositories, written in Go.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- 150 detection rules covering AWS, GitHub, GitLab, GCP, Azure, Slack, Stripe, Twilio, SendGrid, SSH/PGP keys, passwords, connection strings, JWTs, and 100+ more
- Shannon entropy analysis for detecting high-randomness strings
- HIBP breach verification via k-anonymity protocol (your secrets never leave your machine)
- Directory scanning and full git history scanning (branches, depth, date ranges)
- Output as colored terminal tables, JSON, or SARIF v2.1.0
- Layered false positive defense: keyword pre-filter, entropy thresholds, placeholder and template detection, stopwords, allowlists
- Concurrent pipeline with bounded worker pools
- TOML configuration via `.portia.toml` or `pyproject.toml`

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/CarterPerez-dev/portia/main/install.sh | bash
```

To install a certain version, end the line with `| PORTIA_VERSION=v1.0.0 bash`. `PORTIA_INSTALL_DIR` works the same way and changes the target directory, which is `~/.portia/bin` by default.

Or with Go:

```bash
go install github.com/CarterPerez-dev/portia/cmd/portia@latest
```

## Quick Start

```bash
portia scan .
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `portia scan [path]` | Scan a directory for secrets |
| `portia git [repo]` | Scan git history for secrets |
| `portia init` | Initialize `.portia.toml` configuration |
| `portia pyproject` | Create `pyproject.toml` with `[tool.portia]` config |
| `portia config rules` | List all 150 detection rules and their IDs |
| `portia config show` | Show active configuration |

**Flags:** `--format` (terminal/json/sarif), `--verbose`, `--no-color`, `--exclude`, `--max-size`, `--hibp`, `--config`

**Git flags:** `--branch`, `--since`, `--depth`, `--staged`

The report goes to stdout, the banner and all warnings go to stderr, so a redirected report is a valid file:

```bash
portia scan --format json . > report.json
```

A report never shows more than half of a secret it found, and hides one under 16 characters completely. That includes the source line in the terminal report. A secret that occurs several times in a file is listed once, at the first line that has it, and two scans of the same files list the same findings in the same order.

A finished scan exits 0, with or without findings. A path that cannot be scanned, a git object that is missing, and a setting that cannot be used, such as an unknown format or a misspelled key in the config file, are errors with exit code 1.

### Git Scans

`portia git` works in any directory of a repository. It lists a secret once for each file, with the commit that added it and the author of that commit, even if the secret was deleted later.

- `--depth 100` and `--since 2024-01-31` limit the scan to the latest commits. The oldest of them is scanned in full, so a secret that was there before is still found. It is listed without an author, because the scan did not see who added it. The same goes for a shallow clone.
- `--staged` scans the files that the next commit would add or change. In a pre-commit hook that includes what `git commit -a` picks up.

## Configuration

`portia init` writes a `.portia.toml` with every setting. To quiet findings you have checked, tell Portia where or what they are:

```toml
[rules]
disable = ["high-entropy-string"]

[allowlist]
paths = ["^test/fixtures/"]
values = ["^my_test_value$"]
```

`paths` and `values` are regular expressions. `disable` and `enable` take the IDs from `portia config rules`.

A flag on the command line wins over the config file, so `--hibp=false` and `--depth 0` switch off what the file sets.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Secret sprawl, entropy, and breach databases |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
