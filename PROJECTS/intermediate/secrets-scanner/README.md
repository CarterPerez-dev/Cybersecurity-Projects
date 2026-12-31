```regex
██████╗  ██████╗ ██████╗ ████████╗██╗ █████╗
██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██║██╔══██╗
██████╔╝██║   ██║██████╔╝   ██║   ██║███████║
██╔═══╝ ██║   ██║██╔══██╗   ██║   ██║██╔══██║
██║     ╚██████╔╝██║  ██║   ██║   ██║██║  ██║
╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2316%20intermediate-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/secrets-scanner)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![HIBP](https://img.shields.io/badge/HIBP-integrated-2A6DB2?style=flat)](https://haveibeenpwned.com/API/v3)

> Secrets scanner for codebases and git repositories, written in Go.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- 152 detection rules covering AWS, GitHub, GitLab, GCP, Azure, Slack, Stripe, Twilio, SendGrid, SSH/PGP keys, passwords, connection strings, JWTs, and 100+ more
- Shannon entropy analysis for detecting high-randomness strings
- HIBP breach verification via k-anonymity protocol (your secrets never leave your machine)
- Directory scanning and full git history scanning (branches, depth, date ranges)
- Output as colored terminal tables, JSON, or SARIF v2.1.0
- Layered false positive defense: keyword pre-filter, entropy thresholds, placeholder and template detection, stopwords, allowlists
- Warnings that name what could not be searched, such as unreadable files and archives
- Concurrent pipeline with bounded worker pools
- TOML configuration via `.portia.toml` or `pyproject.toml`

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/CarterPerez-dev/portia/main/install.sh | bash
```

The binary goes to `~/.portia/bin`. For another directory, end the line with `| bash -s -- --prefix DIR` or `| PORTIA_INSTALL_DIR=DIR bash`. To install a certain version, end it with `| PORTIA_VERSION=v1.0.0 bash`.

The terminal you installed from may not find `portia` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the first command.

Or with Go:

```bash
go install github.com/CarterPerez-dev/portia/cmd/portia@latest
```

Go puts it into `$(go env GOPATH)/bin`, usually `~/go/bin`. If your terminal does not find `portia` there, run `export PATH="$(go env GOPATH)/bin:$PATH"` first.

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
| `portia config rules` | List all 152 detection rules and their IDs |
| `portia config show` | Show active configuration |

**Flags:** `--format` (terminal/json/sarif), `--verbose`, `--no-color`, `--exclude`, `--max-size`, `--hibp`, `--config`

**Git flags:** `--branch`, `--since`, `--depth`, `--staged`

The report goes to stdout, the banner and all warnings go to stderr, so a redirected report is a valid file:

```bash
portia scan --format json . > report.json
```

A report shows nothing of a password it found. Of a key or token it found, it shows at most the first and last characters, never more than half, and nothing if there are fewer than 16. For context, the terminal report adds the name in front of the secret, or in front of the first password on the line, as in `...DB_PASSWORD=***********...`. It leaves out the rest of the line, because there can be another password in it that Portia does not recognize. A secret that occurs several times in a file is listed once, at the first line that has it, and two scans of the same files list the same findings in the same order.

A finished scan exits 0, with or without findings and warnings. A path that cannot be scanned, a git object that is missing, and a setting that cannot be used, such as an unknown format or a misspelled key in the config file, are errors with exit code 1.

### What Counts as a Password

A key such as `ghp_...` has a format. A password can be any text, so Portia goes by what is around it:

- a name such as `password`, `pwd`, `DB_PASS`, or `passphrase` next to it, for example in source code, a `.env` file, JSON, YAML, XML, SQL, a connection string, an option such as `--password`, or a document that says `Password: ...`
- such a name on a line above it, as in a Kubernetes manifest with `name: DB_PASSWORD` above `value: ...`
- a command or statement that takes a password, such as `curl -u`, `mysql -p...`, `docker login -p`, or `IDENTIFIED BY` in SQL
- its place in an address, as in `https://bob:...@git.example.com`

It drops what reads like a placeholder, a variable, or a function call.

No scanner knows every way to write a password, so a scan without findings does not prove that there is none. Portia misses these, for example:

- `INSERT INTO users VALUES ('bob', 'Winter2024!')`, where only its position gives the password away
- `user and password "bob" / "Winter2024!"`, because either of the two can be meant
- `unzip -P Winter2024! backup.zip`, because Portia does not know every command
- `DB_PASSWORD=correcthorsebattery`, without quotes and without a digit, because source code is full of lines such as `password = hashed_password`
- `password = "hunter2"` or `password = "aaaa1111"`, which are too simple. `Summer2024` is not: 8 characters with a letter and a digit are enough if they do not repeat too much

### Warnings

"No secrets detected" only means something if you know what was looked at. Portia warns about files that it could not search, or only in part:

- files and directories it is not allowed to read
- files over the size limit of 1 MB, which `--max-size` raises
- compressed files, such as zip archives, Office documents, and PDFs, where it only finds what is stored without compression
- binary files, such as databases and programs, where it only finds plain text, and a random string only if there is a name next to it
- Git LFS pointers, whose files are stored elsewhere
- submodules and the history that is missing from a shallow clone, both only with `portia git`

It also warns if it did not find a single file to scan, because the path may be wrong. With `--staged` and `--since` that is only a message on stderr and not a part of the report, since it is normal that nothing changed.

It skips these without a warning:

- images, audio, video, and fonts
- lock files and `go.mod`
- what tools download or generate, such as dependencies, virtual environments, build output, coverage reports, and caches, in directories like `node_modules/`, `vendor/`, `.venv/`, `dist/`, `build/`, `target/`, and `coverage/`, and in the subdirectories of `.gradle/`, `.terraform/`, and `.bundle/`
- the data of version control in `.git/`, `.hg/`, and `.svn/`
- symbolic links and special files, such as named pipes
- submodules that are not checked out, with `portia scan`, which sees an empty directory
- random strings in minified JavaScript and CSS, which are full of them. A key with a known format or a name next to it is reported there as well

Everything else is opened, whatever it is called. `GlobalPathAllowlist` in [`registry.go`](internal/rules/registry.go) has all the names that are skipped. They are rarely worth a look, but that does not make them safe. To scan one of these directories or a file in it, name it: `portia scan dist` checks what you are about to publish, and `portia scan .git/config` finds a password or token in the address of a remote. The list still applies inside a directory you name, so `dist/vendor/` needs a scan of its own.

JSON and SARIF reports repeat the warnings, and the terminal report counts them, so a saved report shows if it covers everything. Warnings do not change the exit code. A CI job that should fail on them can ask the JSON report:

```bash
jq -e '.warnings == null' report.json
```

`--exclude` silences the warning about a file you know. If you name a single file and it cannot be searched at all, such as a Git LFS pointer, a lock file, or a file over the size limit, that is an error.

### Git Scans

`portia git` works in any directory of a repository. It goes through the history of the current branch, or of the one that `--branch` names. A secret is listed once for each file, with the commit that added it and the author of that commit, even if it was deleted later.

- `--depth 100` and `--since 2024-01-31` limit the scan to the latest commits. The oldest of them is scanned in full, so a secret that was there before is still found. It is listed without an author, because the scan did not see who added it. The same goes for a shallow clone.
- `--staged` scans the files that the next commit would add or change. In a pre-commit hook that includes what `git commit -a` picks up.

### Breach Lookups

With `--hibp`, Portia asks Pwned Passwords whether the passwords in your files are known from a breach. It only sends the first 5 characters of a hash. It looks up what the rules `generic-password`, `command-password`, `url-password`, and `generic-secret` find, and nothing else. An API key is not a password, and neither is a whole database URL with a password in it.

Sometimes a file leaves open which text the password is. A value in Base64, as in a Kubernetes Secret, is looked up both as it is and decoded. In `password: "bob:..."`, the first part can be a user name, and in `{user: bob, password: ...}`, the brace can belong to the password or not. Portia then looks up both texts, and the password counts as breached if one of them is listed. A text of fewer than 8 characters behind a user name is the exception. Most short words are listed, so in `bob:hunter2` that proves nothing, and the lookup fails.

A lookup only counts if the answer is a complete list of hashes. If a company proxy, a login page, or a broken connection gets in the way, nobody knows whether the password was breached, and the report says so instead of calling it clean. The same goes if the list does not have a password and the text in the file may not be the real one. That can be because it has an escape, a variable, a second parameter, or formatting in it, such as `&amp;`, `${NAME}`, `&lang=en`, or the `**` of a bold text, or because the file is binary or mixes encodings:

| Format | Not breached | Lookup failed | Not looked up |
|--------|--------------|---------------|---------------|
| Terminal | `not found in breaches` | `lookup failed, breach status unknown` | nothing |
| JSON | `"hibp_status": "clean"` | `"hibp_status": "error"` | `"hibp_status": "skipped"` |
| SARIF | `"hibp_breached": false` | `"hibp_failed": true` | neither property |

Every reason for failed lookups is a warning of its own, with the number of lookups that failed for it. Failed lookups do not change the exit code either.

## Configuration

`portia init` writes a `.portia.toml` with every setting. To quiet findings you have checked, tell Portia where or what they are:

```toml
[rules]
disable = ["high-entropy-string"]

[allowlist]
paths = ["^test/fixtures/"]
values = ["^my_test_value$"]
```

`paths` and `values` are regular expressions. `disable` and `enable` take the IDs from `portia config rules`. If you disable a rule for database URLs, such as `postgres-connection`, `url-password` still reports the password in them, so disable that one too. To quiet a single URL, leave the rules on and put it into `values`.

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
