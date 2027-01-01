# Portia - Secrets Scanner for Codebases

## What This Is

Portia is a Go CLI tool that scans source code directories and git history for leaked secrets: API keys, passwords, tokens, private keys, connection strings. It uses 152 detection rules, Shannon entropy analysis, a layered false positive filter, and optional Have I Been Pwned breach verification. Files are split into 50-line chunks and processed through a bounded concurrent worker pool, with results reported in terminal, JSON, or SARIF format.

The name comes from Shakespeare's *The Merchant of Venice*, where Portia is the one who exposes what's hidden in the contract. This tool does the same for your codebase.

## Why This Matters

Hardcoded secrets in source code are one of the most common and most damaging security mistakes in software development. This isn't theoretical. Here are three incidents that show exactly why this matters:

**Uber, 2016 - Hardcoded AWS Keys on GitHub**
An Uber engineer had posted an AWS access key to a private GitHub repository. Attackers got into that repo with passwords that had leaked in other breaches, and used the key to reach an S3 bucket containing the personal information of 57 million riders and drivers. Uber paid $148 million in settlements. The key was in the code in plain text. It was not the first time either: in 2014, an intruder had used an AWS key that an Uber engineer had posted publicly to GitHub. A tool like Portia, scanning on every commit, would have flagged `AKIA...` patterns immediately using the `aws-access-key-id` rule defined in `internal/rules/builtin.go`. The regex `\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b` catches exactly this format.

**CircleCI, January 2023 - Secrets Stored at a CI Provider**
An attacker compromised a CircleCI engineer's laptop and used the session cookie to access internal systems. They then copied the environment variables, tokens, and keys that customers had stored there. The data was encrypted, but they took the encryption keys from a running process. On January 4, CircleCI urged all customers to rotate every secret stored in CircleCI. No scanner prevents such a breach, but it helps with the cleanup: to rotate a secret, you have to find every copy of it. Portia's generic rules for `password`, `secret`, `token`, and `api_key` assignments find the ones in code and CI configs.

**Codecov, April 2021 - Supply Chain Attack via Exfiltrated Tokens**
Attackers modified Codecov's bash uploader script to exfiltrate environment variables from CI environments. Every CI job that ran the altered script sent the attackers whatever tokens and keys were present in its environment, such as credentials for GitHub, AWS, and internal services. The modified script ran for two months before detection. Among the affected companies: Twilio, HashiCorp, Confluent. Portia detects tokens for GitHub (`ghp_`, `gho_`, `ghs_`), HashiCorp Vault (`hvs.`, `hvb.`, `hvr.`), and many other providers, all defined in `internal/rules/builtin.go`.

The common thread: whoever gets into a repository or a CI system can take the secrets in it. Automated tools can keep secrets out of the code in the first place. That's what this project builds.

## What You'll Learn

Building this project teaches you both security concepts and real Go engineering patterns.

**Security Concepts:**
- **Secret sprawl and why it happens** - Why developers keep hardcoding credentials despite knowing better, and the systemic solutions (environment variables, vault integrations, pre-commit hooks)
- **Shannon entropy for anomaly detection** - Using information theory to distinguish random API keys from normal English text. The math is at `internal/rules/entropy.go`.
- **k-Anonymity** - A privacy property that Junade Ali of Cloudflare suggested for Troy Hunt's Pwned Passwords. With it, you can check if a secret appears in breach databases without revealing the secret itself. Implementation at `internal/hibp/client.go`.
- **False positive reduction** - Why naive regex scanning produces thousands of garbage results, and the layered filtering approach that makes output actually useful. See `internal/engine/filter.go`.
- **SARIF for CI integration** - The industry-standard format that GitHub, Azure DevOps, and other CI platforms consume to show security findings inline on pull requests.

**Technical Skills (Go-specific):**
- **errgroup concurrent pipelines** - Bounded worker pools using `golang.org/x/sync/errgroup` with channel-based communication. The full pipeline is at `internal/engine/pipeline.go`.
- **Cobra CLI framework** - Building a multi-command CLI with persistent flags, config file support, and subcommands. Root command at `internal/cli/root.go`.
- **go-git library** - Programmatic git history traversal, commit walking, blob reading, and staged file scanning without shelling out to `git`. See `internal/source/git.go`.
- **Circuit breaker pattern** - Using `gobreaker` to prevent cascading failures when external APIs (HIBP) are down. Configured at `internal/hibp/client.go`.
- **LRU caching** - Bounded in-memory caching with `hashicorp/golang-lru` to avoid redundant API calls. See `internal/hibp/client.go`.
- **TOML configuration** - Layered config resolution with CLI flags > config file > defaults. Supports both `.portia.toml` and `pyproject.toml` (`[tool.portia]` table). See `internal/config/config.go` and `internal/cli/root.go`.

**Tools and Techniques:**
- **Regex crafting for security** - Writing patterns that match real credential formats (AWS key prefixes, GitHub token formats, Stripe key patterns) while avoiding false positives
- **just task runner** - Using `Justfile` as an alternative to Makefiles for build, test, lint workflows
- **golangci-lint** - Static analysis configuration at `.golangci.yml` for enforcing code quality

## Prerequisites

**Required knowledge:**
- **Go basics** - You need to understand goroutines, channels, interfaces, and structs. The pipeline uses all of these heavily. If `go func()` or `chan types.Chunk` looks unfamiliar, work through the Go Tour first.
- **Regular expressions** - The detection engine is built on regex. You should know capture groups, quantifiers, character classes, and non-capturing groups. The rules at `internal/rules/builtin.go` use all of these.
- **Git fundamentals** - You should understand commits, branches, staging, and blobs. The git scanner walks these structures programmatically.

**Tools you'll need:**
- **Go 1.26+** - The version that `go.mod` asks for. Go 1.21 and later download it on their own when you build, unless `GOTOOLCHAIN=local` is set
- **just** - Task runner. Install with `cargo install just` or your package manager
- **git** - To clone the repository and to run the tests, which build their own repositories with it. Portia itself reads repositories without it

**Helpful but not required:**
- **Information theory** - Understanding entropy helps, but the concepts doc explains it from scratch
- **SARIF specification** - The OASIS standard for static analysis results. You can read the output without knowing the spec.

## Installation

Three ways to install Portia:

**Option 1: Install script** (no Go required)
```bash
curl -fsSL https://raw.githubusercontent.com/CarterPerez-dev/portia/main/install.sh | bash
```

This downloads a pre-built binary for your platform (Linux/macOS, amd64/arm64) and puts it in `~/.portia/bin`. If no binary is available, the script builds the same version from source. Without Go, with one older than 1.21, or when the build with yours fails, it downloads one, checks its SHA-256, uses it for this build only, and removes it afterwards. A newer Go that is still too old for that version downloads the one it needs by itself and keeps it in its module cache.

The terminal you installed from may not find `portia` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the first command.

**Option 2: Go install**
```bash
go install github.com/CarterPerez-dev/portia/cmd/portia@latest
```

Requires Go 1.26+. The binary is placed in your `$GOPATH/bin` (or `$GOBIN`).

**Option 3: Build from source** (requires Go 1.26+)
```bash
cd PROJECTS/intermediate/secrets-scanner
go build -o portia ./cmd/portia
```

This is the path you'll use when working through this project and making changes to the code.

## Quick Start

Get the project running:
```bash
cd PROJECTS/intermediate/secrets-scanner

./portia scan ./testdata/fixtures

./portia scan --format json ./testdata/fixtures

./portia scan --hibp ./testdata/fixtures

./portia git --depth 10 .

./portia git --staged .
```

Expected output on the test fixtures: colored terminal output showing 7 detected secrets with severity levels, rule IDs, file paths, line numbers, entropy scores, and masked secret values.

The two `git` commands find the repository from any directory inside of it. Here that is the whole Cybersecurity-Projects repository around this project, so `--depth 10` reports hundreds of findings, most of them from other projects. `--staged` has nothing to scan until you `git add` something.

To initialize a config file:
```bash
./portia init
```

This creates `.portia.toml` with default settings. Edit it to disable rules, set excludes, allowlist known values, or enable HIBP checking by default.

For Python projects, you can use `pyproject.toml` instead:
```bash
./portia pyproject
```

This creates a `pyproject.toml` with a `[tool.portia]` section. Portia automatically reads from `pyproject.toml` when no `.portia.toml` is found. In both files every key is optional, and what you leave out keeps its default.

## Project Structure

```
secrets-scanner/
├── cmd/portia/main.go           # Entry point, calls cli.Execute()
├── internal/
│   ├── cli/                     # Cobra commands
│   │   ├── root.go              # Root command, flag definitions, config init
│   │   ├── scan.go              # `portia scan` - directory scanning
│   │   ├── git.go               # `portia git` - git history scanning
│   │   ├── init.go              # `portia init` + `portia pyproject` - create config files
│   │   └── config.go            # `portia config` - show current config
│   ├── config/
│   │   └── config.go            # TOML config loader, defaults, search paths
│   ├── engine/
│   │   ├── detector.go          # Applies rules to chunks, entropy validation
│   │   ├── orsecrets.go         # What else a password can be, if the file leaves it open
│   │   ├── replacement.go       # Reads what sed and perl write with s/old/new/
│   │   ├── filter.go            # Placeholders, templates, references, stopwords
│   │   └── pipeline.go          # errgroup worker pool, deduplication
│   ├── hibp/
│   │   └── client.go            # k-anonymity API client, LRU cache, circuit breaker
│   ├── reporter/
│   │   ├── reporter.go          # Reporter interface and factory
│   │   ├── mask.go              # Hides secrets in what the reports print
│   │   ├── terminal.go          # Colored terminal output
│   │   ├── json.go              # JSON output format
│   │   └── sarif.go             # SARIF v2.1.0 output for CI integration
│   ├── rules/
│   │   ├── assignment.go        # Patterns for passwords and keys that only a name gives away
│   │   ├── builtin.go           # 152 detection rules covering AWS, GitHub, etc.
│   │   ├── entropy.go           # Shannon entropy and high-entropy token extraction
│   │   └── registry.go          # Rule storage and selection, keyword matching, allowlists
│   ├── source/
│   │   ├── source.go            # Source interface, encodings, 50-line chunking, gaps
│   │   ├── directory.go         # Filesystem walker
│   │   └── git.go               # Git history scanner using go-git
│   └── ui/                      # Colors, spinner, banner, symbols
├── pkg/types/types.go           # Core types: Finding, Chunk, Rule, Severity
├── testdata/fixtures/            # Test secrets for integration testing
├── Justfile                      # Task runner
└── .golangci.yml                 # Linter configuration
```

## Development Commands

This project uses [`just`](https://github.com/casey/just) as a command runner. Run `just` with no arguments to see all available commands.

| Command | Description |
|---------|-------------|
| `just lint` | Run golangci-lint |
| `just lint-fix` | Run golangci-lint with auto-fix |
| `just format` | Format code via golangci-lint |
| `just vet` | Run `go vet` |
| `just tidy` | Run `go mod tidy` |
| `just test` | Run all tests with race detector |
| `just test-v` | Run tests with verbose output |
| `just cover` | Run tests with coverage summary |
| `just cover-html` | Generate HTML coverage report |
| `just ci` | Run lint + test (full CI check) |
| `just check` | Run lint + vet |
| `just run <args>` | Run portia with arguments (e.g., `just run scan .`) |
| `just dev-scan` | Scan testdata directory |
| `just dev-git` | Scan current repo git history |
| `just dev-json` | Scan testdata with JSON output |
| `just dev-sarif` | Scan testdata with SARIF output |
| `just dev-rules` | List all detection rules |
| `just build` | Production build to `bin/portia` |
| `just install` | `go install` to `$GOPATH/bin` |
| `just info` | Show project/Go/OS info |
| `just clean` | Remove build artifacts |

## Next Steps

Work through the documents in order:

1. **01-CONCEPTS.md** - Security concepts: secret sprawl, Shannon entropy, regex-based detection, false positive filtering, k-anonymity, SARIF
2. **02-ARCHITECTURE.md** - System design: pipeline architecture, concurrency model, data flow, component interactions
3. **03-IMPLEMENTATION.md** - Code walkthrough: every key file and why it works the way it does
4. **04-CHALLENGES.md** - Extensions: pre-commit hooks, custom rules, incremental scanning, GitHub Actions

## Common Issues

**"No secrets detected" on real code:**
Your code might be clean. Try scanning `testdata/fixtures/` first to confirm the tool works. If scanning real code, check that you're not excluding too many paths. Use `--verbose` to see which files are being scanned. Some are skipped without a message:

- Images, audio, video, and fonts, going by the file extension.
- Lock files such as `uv.lock`, and `go.mod`.
- What tools download or generate, in directories such as `node_modules/`, `vendor/`, `.venv/`, `build/`, `dist/`, `out/`, `target/`, and `coverage/`, and in the subdirectories of `.gradle/`, `.terraform/`, and `.bundle/`. The full list is `GlobalPathAllowlist` in `internal/rules/registry.go`. It applies below the directory you name, so `portia scan ./vendor` does scan `vendor/`.
- `.git/`, `.hg/`, and `.svn/`. One file in there is worth a look of its own: after `git clone https://user:token@host/repo`, the token is in `.git/config`. To check it, name the file: `portia scan .git/config`. Portia knows the tokens of GitHub, GitLab, and many other services by their format, and the rule `url-password` reports what else stands in the place of a password in a URL, unless it is as simple as `hunter2`.
- Symbolic links below that directory, and special files such as named pipes.
- Submodules that are not checked out. To `portia scan` they are empty directories. `git submodule update --init` fills them.
- Random strings in minified JavaScript and CSS, such as `app.min.js`. A single library can have more than a hundred, since the color tables in `d3.min.js` look just like keys. The rules do search those files, so `password:"..."` and `ghp_...` are found.
- What you excluded yourself.

**"No secrets detected in what was scanned":**
Portia came across something that can hold a secret and could not search it, or only in part. The warnings on stderr say what. JSON and SARIF reports repeat them.

| Warning | What it means and what to do |
|---------|------------------------------|
| `no files were scanned` | There is no file at that path, or all of them were skipped. Check the path and the exclude patterns. With `--staged` and `--since` it is normal that nothing changed, so this message only appears on stderr, and the report is a complete one |
| `open data: permission denied` | Run the scan as a user who may read `data` |
| `... file(s) over the size limit` | The limit is 1 MB. Raise it with `--max-size`, which takes bytes |
| `... compressed file(s)` | Unpack them and scan the result. Portia only finds what they store without compression, as an archive of Python's `zipapp` does. `.docx`, `.xlsx`, and `.jar` files are zip archives as well, and most of the text in a PDF is compressed too |
| `... binary file(s)` | A database, a program, a tar archive, or something else that is not text, or not in an encoding that Portia can read. Portia searches the plain text in it, and reports what has a known format, such as `ghp_...`, or a name next to it, such as `password=...`. It does not report a random string that stands alone, because programs are full of those. So a key that is compiled into a program can go unnoticed, and so can text that is compressed, encoded, or stored without a gap between two values |
| `... Git LFS pointer(s)` | Git LFS keeps the file somewhere else. Fetch it with `git lfs pull` and scan the directory |
| `... submodule(s)` | Run `portia git` in each submodule. Its history belongs to another repository |
| `the history before this shallow clone` | The clone lacks older commits, and some of them can belong to the scan. A secret that was deleted in one of them is still in the repository that the clone was made from. Run `git fetch --unshallow` first. In GitHub Actions, set `fetch-depth: 0` for `actions/checkout`, which otherwise fetches a single commit. With `--since`, the warning goes by the date of the commit where the clone ends, so it is missing if a wrong clock made that too early |

A text file that is reported as binary probably has UTF-16 in it without a byte order mark at the start. In Windows PowerShell 5.1, `echo "API_KEY=..." >> .env` does that to a file that was plain text before. Portia looks for secrets in such lines as well, but without the mark it has to guess where they are. To be sure, save the file as UTF-8. If all of it is UTF-16, `iconv -f UTF-16LE -t UTF-8` converts it.

To silence the warning about a file you have checked, exclude it: `--exclude gradle-wrapper.jar`.

**Git scan is slow:**
A history scan reads every version of every file once. Use `--depth` to limit how many commits to scan. `--depth 100` starts at the 100th newest commit: it scans the files as they were then, and what changed since. For a quick check, use `--staged` to scan only staged changes.

**A finding from a git scan has no author:**
It is from the oldest commit that was scanned. With `--depth`, `--since`, or a shallow clone, the scan starts somewhere in the middle of the history. It finds what is in the files at that point, but it cannot see whether this commit added it or an older one did, so it names nobody. Scan the whole history to find out. A shallow clone needs `git fetch --unshallow` for that.

**Git scan stops with "object not found":**
The clone is a partial one, made with `git clone --filter=...`. It lacks files or directories that git would fetch when it needs them. Portia only reads what is on disk, and it stops because a scan with gaps would look like a clean one. Scan a clone made without `--filter`.

**Git scan stops with "does not support extension: worktreeconfig":**
The configuration of the repository has `extensions.worktreeConfig`, which `git sparse-checkout set` turns on. go-git, the library that Portia reads repositories with, does not support it. Scan a fresh clone, because `git clone` does not copy this setting.

**Too many false positives:**
The filter system (stopwords, placeholders, templates) handles most cases, but project-specific patterns may need custom allowlisting. Edit `.portia.toml`:

```toml
[rules]
disable = ["high-entropy-string"]

[allowlist]
paths = ["^test/fixtures/"]
values = ["^my_test_value$"]
stopwords = ["mycompany"]
```

- `disable` turns rules off, and `enable` runs only the ones you list. `portia config rules` prints all IDs. `high-entropy-string` is the scan for random-looking values that no rule covers, and the usual source of noise in files full of hashes.
- `paths` and `values` are regular expressions that may match anywhere, so anchor them with `^` and `$` to be exact. `scan.excludes` in the same file is different: it takes file name globs and parts of a path.
- `stopwords` drops every finding whose value contains one of the words, in upper or lower case. A word needs at least 4 characters.
- A value that you allow is quiet as a whole. If it is a database URL, the password in it is not reported on its own either. That takes the rule that finds the URL. If you disable `postgres-connection` or one of its siblings, `url-password` reports the password in the URL, even if the URL is in `values`.

A rule ID that does not exist or a pattern that does not compile stops the scan, because ignoring it would silently change what is reported. The same goes for a key that does not exist, such as `exclude` where `excludes` was meant, an unknown `--format`, a `--since` date that is not in the form `2024-01-31`, a negative number, and a `--config` file that does not exist.

**Scan stops with "load config: pyproject.toml":**
Portia reads the `pyproject.toml` in the current directory if there is no `.portia.toml`, and this one is not valid TOML. That is normal for the template of a project generator, where `name = {{ cookiecutter.slug }}` is filled in later. Run `portia init`. Portia then uses the `.portia.toml` from there and no longer looks at the other file.

**HIBP checking fails:**
You are offline, the API is down, or something in between answers for it. Portia prints every reason on stderr, with the number of lookups that failed for it, for example:

| Reason | Usual cause |
|--------|-------------|
| `connection refused`, `no such host` | No connection to the API or to the proxy |
| `line 1 is not a hash and a count` | A web page instead of the list, such as the block page of a company proxy |
| `HIBP API status: 302` | A redirect, for example to the login page of a hotel. Portia does not follow it, because the start of the hash is only meant for the API |
| `not a complete list, which has at least 800 hashes` | Only a part of the list, or an empty answer |
| `unexpected EOF` | The connection broke in the middle of the answer |
| `no length, so it could be cut short` | A proxy that ends its answers by closing the connection. A broken connection looks the same |
| `retries exhausted (429)` | A proxy that limits requests. The Pwned Passwords API has no rate limit of its own |
| `circuit breaker is open` | Portia stops asking for a minute after 5 failed lookups in a row. Another warning has their reason |

The circuit breaker at `internal/hibp/client.go` opens after 5 failed lookups in a row and prevents further requests for 60 seconds. This is by design. If the API is consistently unavailable, the scan still completes without breach data and exits 0. The report marks those findings with `lookup failed, breach status unknown` and counts them apart in the summary, for example `0 checked, 0 breached, 2 failed`.

Some passwords fail although the API answers, because the text in the file may not be what somebody types into a login form:

- A password with characters such as `ü` from a file that is neither UTF-8 nor UTF-16. The API lists the hashes of UTF-8 text, and in another encoding the same password has another hash.
- A password that the file does not write as it is. That can be an escape, such as `Kr\u00e4uter24` in JSON, `R&amp;D` in XML, `s3cret%21` in a URL, or the backtick that PowerShell puts in front of a `$`. It can be a character that is written twice, such as the quote in `'it''s'` in YAML, `%%` in an INI file, or `$$` in a Docker Compose file. A shell needs even more for a quote in quotes, as in `'it'\''s'`. Or it is a variable, such as `$YEAR`, `${NAME}`, `{{ name }}`, or `%(name)s`. A name in lower case is an exception: `Winter$year-Rain` looks like a password with a `$` in it, so Portia takes it for one.
- A password with something behind it that looks like the next parameter of a list, such as `root123&useSSL=false`, or like the next command, such as `Winter2024!&&make`. Portia cannot tell whether that is a part of it. If the text in front has at least 8 characters, it looks that up as well, and the lookup only fails if neither is listed.
- A text such as `bob:hunter2`, where `bob` can be a user or a part of the password. If only `hunter2` is listed, that proves nothing, because the API lists most short words. From 8 characters behind the colon, Portia looks up both texts, and either of them counts.
- A password with formatting from the text around it, such as the `**` at the end of a bold text in Markdown, a typographic quote, or a non-breaking space.
- A password from a binary or compressed file, or from a file that mixes encodings. What is stored right behind it can look like a part of it, and a letter can come out wrong.

The hash of such a text is not the hash of the password, so it says nothing if the API does not list it. If the API lists the text as Portia found it, it does count as breached. The Base64 of a Kubernetes Secret is no problem, because Portia looks up the decoded text as well.

**Build errors with Go version:**
`go.mod requires go >= 1.26.0` means that your Go is older and is not allowed to download a newer one. Check the version with `go version` and the setting with `go env GOTOOLCHAIN`. Install Go 1.26, or build with `GOTOOLCHAIN=auto go build ./...`.

## Related Projects

Other projects in this repository that complement secrets scanning:

- **api-security-scanner** (`PROJECTS/intermediate/api-security-scanner/`) - Scans APIs for security misconfigurations. Where Portia finds secrets in code, this project tests whether APIs are properly secured at runtime.
- **docker-security-audit** (`PROJECTS/intermediate/docker-security-audit/`) - Audits Docker images and configs for security issues. Complements Portia by checking container environments where secrets are often exposed via environment variables.
- **api-rate-limiter** (`PROJECTS/advanced/api-rate-limiter/`) - Implements rate limiting algorithms. Relevant because Portia's HIBP client is the other side of it: it limits its own requests, waits after a 429 response, and uses the same circuit breaker pattern to leave a failing API alone.
